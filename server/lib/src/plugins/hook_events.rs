// Queues a `hook_event` entry for each change to a person or group, for
// kanidm-hook-runner to act on (see book/src/integrations/hooks.md).

use std::sync::Arc;

use kanidm_proto::v1::{HookEventKind, HookObjectKind, OutboundMessage};

use crate::{
    event::{CreateEvent, DeleteEvent, ModifyEvent},
    plugins::Plugin,
    prelude::*,
    schema::SchemaTransaction,
};

pub struct HookEvents;

// Only these attributes produce `updated` events: persons are also modified on
// every login (sessions), which no hook cares about.
const PERSON_ATTRS: &[Attribute] = &[
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::Mail,
    Attribute::Class,
    Attribute::GidNumber,
    Attribute::LoginShell,
    Attribute::MemberOf,
    Attribute::AccountExpire,
    Attribute::AccountValidFrom,
    Attribute::SshPublicKey,
];

const GROUP_ATTRS: &[Attribute] = &[
    Attribute::Name,
    Attribute::Description,
    Attribute::Mail,
    Attribute::Class,
    Attribute::GidNumber,
    Attribute::Member,
];

fn object_kind(entry: &EntrySealedCommitted) -> Option<HookObjectKind> {
    // Builtin groups and accounts are maintained by migrations, not by people.
    if entry.get_uuid() < DYNAMIC_RANGE_MINIMUM_UUID {
        return None;
    }
    if entry.attribute_equality(Attribute::Class, &EntryClass::Person.into()) {
        Some(HookObjectKind::Person)
    } else if entry.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
        Some(HookObjectKind::Group)
    } else {
        None
    }
}

fn is_recycled(entry: &EntrySealedCommitted) -> bool {
    entry.attribute_equality(Attribute::Class, &EntryClass::Recycled.into())
}

fn name_of(entry: &EntrySealedCommitted) -> String {
    entry
        .get_ava_single_iname(Attribute::Name)
        .map(str::to_string)
        .unwrap_or_default()
}

fn event(
    kind: HookEventKind,
    object: HookObjectKind,
    entry: &EntrySealedCommitted,
    previous_name: Option<String>,
    changed: Vec<String>,
) -> OutboundMessage {
    OutboundMessage::HookEventV1 {
        event: kind,
        object,
        uuid: entry.get_uuid(),
        name: name_of(entry),
        previous_name,
        changed,
    }
}

fn changed_attrs(
    object: HookObjectKind,
    pre: &EntrySealedCommitted,
    post: &EntrySealedCommitted,
) -> Vec<String> {
    let watched = match object {
        HookObjectKind::Person => PERSON_ATTRS,
        HookObjectKind::Group => GROUP_ATTRS,
    };
    watched
        .iter()
        .filter(
            |attr| match (pre.get_ava_set(attr), post.get_ava_set(attr)) {
                (Some(before), Some(after)) => !before.equal(after),
                (None, None) => false,
                _ => true,
            },
        )
        .map(|attr| attr.as_str().to_string())
        .collect()
}

fn modify_events(
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntrySealedCommitted],
) -> Vec<OutboundMessage> {
    pre_cand
        .iter()
        .zip(cand)
        .filter_map(|(pre, post)| {
            let object = object_kind(post)?;
            match (is_recycled(pre), is_recycled(post)) {
                // Revived from the recycle bin.
                (true, false) => Some(event(HookEventKind::Created, object, post, None, vec![])),
                (false, false) => {
                    let changed = changed_attrs(object, pre, post);
                    if changed.is_empty() {
                        return None;
                    }
                    let previous_name =
                        Some(name_of(pre)).filter(|previous| *previous != name_of(post));
                    Some(event(
                        HookEventKind::Updated,
                        object,
                        post,
                        previous_name,
                        changed,
                    ))
                }
                _ => None,
            }
        })
        .collect()
}

/// For writes that bypass the plugins, such as memberof updating members.
pub(crate) fn queue_modify_events(
    qs: &mut QueryServerWriteTransaction,
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntrySealedCommitted],
) -> Result<(), OperationError> {
    queue(qs, modify_events(pre_cand, cand))
}

fn queue(
    qs: &mut QueryServerWriteTransaction,
    events: Vec<OutboundMessage>,
) -> Result<(), OperationError> {
    // Older domain levels (still migrating) have no hook_event class yet.
    if events.is_empty()
        || !qs.hook_events_enabled()
        || !qs
            .get_schema()
            .get_classes()
            .contains_key(EntryClass::HookEvent.as_ref())
    {
        return Ok(());
    }
    qs.queue_hook_events(events)
}

impl Plugin for HookEvents {
    fn id() -> &'static str {
        "plugin_hook_events"
    }

    #[instrument(level = "debug", name = "hook_events_post_create", skip_all)]
    fn post_create(
        qs: &mut QueryServerWriteTransaction,
        cand: &[EntrySealedCommitted],
        _ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        let events = cand
            .iter()
            .filter_map(|entry| {
                object_kind(entry)
                    .map(|object| event(HookEventKind::Created, object, entry, None, vec![]))
            })
            .collect();
        queue(qs, events)
    }

    #[instrument(level = "debug", name = "hook_events_post_modify", skip_all)]
    fn post_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        _me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        queue(qs, modify_events(pre_cand, cand))
    }

    #[instrument(level = "debug", name = "hook_events_post_batch_modify", skip_all)]
    fn post_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        _me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        queue(qs, modify_events(pre_cand, cand))
    }

    #[instrument(level = "debug", name = "hook_events_post_delete", skip_all)]
    fn post_delete(
        qs: &mut QueryServerWriteTransaction,
        cand: &[EntrySealedCommitted],
        _de: &DeleteEvent,
    ) -> Result<(), OperationError> {
        let events = cand
            .iter()
            .filter_map(|entry| {
                object_kind(entry)
                    .map(|object| event(HookEventKind::Deleted, object, entry, None, vec![]))
            })
            .collect();
        queue(qs, events)
    }
}

#[cfg(test)]
mod tests {
    use kanidm_proto::v1::{HookEventKind, HookObjectKind, OutboundMessage};

    use crate::prelude::*;

    fn queued_events(qs: &mut QueryServerWriteTransaction) -> Vec<OutboundMessage> {
        let mut entries = qs
            .internal_search(filter!(f_eq(
                Attribute::Class,
                EntryClass::HookEvent.into()
            )))
            .expect("search hook events");
        entries.sort_by_key(|entry| entry.get_ava_single_datetime(Attribute::SendAfter));
        entries
            .iter()
            .filter_map(|entry| {
                entry
                    .get_ava_set(Attribute::MessageTemplate)
                    .and_then(|vs| vs.as_message())
                    .cloned()
            })
            .collect()
    }

    fn kinds(events: &[OutboundMessage]) -> Vec<(HookEventKind, HookObjectKind, String)> {
        events
            .iter()
            .filter_map(|message| match message {
                OutboundMessage::HookEventV1 {
                    event,
                    object,
                    name,
                    ..
                } => Some((*event, *object, name.clone())),
                _ => None,
            })
            .collect()
    }

    #[qs_test]
    async fn test_hook_events_person_lifecycle(server: &QueryServer) {
        let mut qs = server.write(duration_from_epoch_now()).await.expect("txn");
        let person_uuid = Uuid::new_v4();
        let group_uuid = Uuid::new_v4();

        qs.internal_create(vec![
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname("hookperson")),
                (Attribute::Uuid, Value::Uuid(person_uuid)),
                (Attribute::DisplayName, Value::new_utf8s("Hook Person"))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("hookgroup")),
                (Attribute::Uuid, Value::Uuid(group_uuid))
            ),
        ])
        .expect("create");

        let created = kinds(&queued_events(&mut qs));
        assert!(created.contains(&(
            HookEventKind::Created,
            HookObjectKind::Person,
            "hookperson".to_string()
        )));
        assert!(created.contains(&(
            HookEventKind::Created,
            HookObjectKind::Group,
            "hookgroup".to_string()
        )));

        // Adding a member changes the group's member and the person's memberof.
        qs.internal_modify_uuid(
            group_uuid,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(person_uuid)),
        )
        .expect("add member");
        let events = queued_events(&mut qs);
        let person_update = events.iter().find_map(|message| match message {
            OutboundMessage::HookEventV1 {
                event: HookEventKind::Updated,
                object: HookObjectKind::Person,
                changed,
                ..
            } => Some(changed.clone()),
            _ => None,
        });
        // memberof also adds the memberof class on the first membership.
        assert!(person_update.is_some_and(|changed| changed.contains(&"memberof".to_string())));

        let before = queued_events(&mut qs).len();
        // Not a watched attribute: no event.
        qs.internal_modify_uuid(
            person_uuid,
            &ModifyList::new_purge_and_set(Attribute::LegalName, Value::new_utf8s("Legal")),
        )
        .expect("set legal name");
        assert_eq!(queued_events(&mut qs).len(), before);

        qs.internal_modify_uuid(
            person_uuid,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("hookrenamed")),
        )
        .expect("rename");
        let renamed = queued_events(&mut qs).into_iter().any(|message| {
            matches!(message, OutboundMessage::HookEventV1 {
                event: HookEventKind::Updated,
                ref name,
                previous_name: Some(ref previous),
                ..
            } if name == "hookrenamed" && previous == "hookperson")
        });
        assert!(renamed);

        qs.internal_delete_uuid(person_uuid).expect("delete");
        assert!(kinds(&queued_events(&mut qs)).contains(&(
            HookEventKind::Deleted,
            HookObjectKind::Person,
            "hookrenamed".to_string()
        )));

        qs.commit().expect("commit");
    }
}
