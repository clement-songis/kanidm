//! Building blocks shared by the admin pages: reading an entry with its effective access,
//! rendering an attribute form from a list of fields, and saving such a form in one
//! transaction.

use crate::https::{
    extractors::DomainInfoRead,
    middleware::KOpId,
    v1_oauth2::image_from_multipart,
    views::{
        errors::HtmxError,
        reauth::{uat_privileges_active, uat_privileges_possible},
        ErrorToastPartial,
    },
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::response::{IntoResponse, Response};
use axum_htmx::{HxReswap, HxRetarget, SwapOption};
use kanidm_proto::{
    attribute::Attribute,
    internal::OperationError,
    scim_v1::{
        server::{ScimEffectiveAccess, ScimEntryKanidm, ScimValueKanidm},
        ScimEntryGetQuery, ScimFilter,
    },
    v1::Entry as ProtoEntry,
};
use kanidmd_lib::{
    constants::{
        EntryClass, UUID_DOMAIN_ADMINS, UUID_IDM_ACCOUNT_POLICY_ADMINS,
        UUID_IDM_APPLICATION_ADMINS, UUID_IDM_GROUP_ADMINS, UUID_IDM_OAUTH2_ADMINS,
        UUID_IDM_OAUTH2_CLIENT_ADMINS, UUID_IDM_PEOPLE_ADMINS, UUID_IDM_PEOPLE_ON_BOARDING,
        UUID_IDM_PEOPLE_PII_READ, UUID_IDM_RECYCLE_BIN_ADMINS, UUID_IDM_SERVICE_ACCOUNT_ADMINS,
        UUID_IDM_SERVICE_DESK, UUID_IDM_UNIX_ADMINS, UUID_SYSTEM_ADMINS,
    },
    filter::{f_and, f_eq, Filter, FilterInvalid, FC},
    idm::authentication::ClientAuthInfo,
    prelude::PartialValue,
};
use std::collections::{BTreeMap, BTreeSet};
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

#[derive(Template, WebTemplate)]
#[template(path = "admin/saved_toast.html")]
pub(crate) struct SavedToast {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FieldKind {
    Text,
    /// One value per line.
    Multi,
    /// Unset, true or false: an absent boolean often has its own default.
    Bool,
    DateTime,
    Number,
    Url,
    /// The stored value can not be shown back, so an empty input keeps it.
    WriteOnly,
}

#[derive(Clone)]
pub(crate) struct FieldSpec {
    pub attr: Attribute,
    pub label: &'static str,
    pub kind: FieldKind,
    pub hint: &'static str,
}

impl FieldSpec {
    pub(crate) const fn new(
        attr: Attribute,
        label: &'static str,
        kind: FieldKind,
        hint: &'static str,
    ) -> Self {
        FieldSpec {
            attr,
            label,
            kind,
            hint,
        }
    }
}

pub(crate) struct FieldView {
    pub name: String,
    pub label: &'static str,
    pub kind: FieldKind,
    pub value: String,
    pub hint: String,
    pub writable: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/attr_form_partial.html")]
pub(crate) struct AttrFormPartial {
    pub id: &'static str,
    pub action: String,
    pub fields: Vec<FieldView>,
    pub can_unlock: bool,
    pub writable: bool,
}

impl AttrFormPartial {
    pub(crate) fn empty(id: &'static str) -> Self {
        AttrFormPartial {
            id,
            action: String::new(),
            fields: Vec::new(),
            can_unlock: false,
            writable: false,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// An entry as the admin pages see it: its values, rendered as strings, and what the
/// current session may do with them.
pub(crate) struct AdminEntry {
    pub uuid: Uuid,
    pub attrs: BTreeMap<Attribute, ScimValueKanidm>,
    pub access: ScimEffectiveAccess,
    pub can_rw: bool,
    /// Whether to offer elevating the session to edit the entry.
    pub can_unlock: bool,
}

impl AdminEntry {
    fn from_scim(entry: ScimEntryKanidm, can_rw: bool) -> Option<Self> {
        Some(AdminEntry {
            uuid: entry.header.id,
            access: entry.ext_access_check?,
            attrs: entry.attrs,
            can_rw,
            can_unlock: false,
        })
    }

    pub(crate) fn unlockable(self, can_unlock: bool) -> Self {
        AdminEntry { can_unlock, ..self }
    }

    pub(crate) fn values(&self, attr: &Attribute) -> Vec<String> {
        self.attrs
            .get(attr) // skip_route_check: the API docs test reads any get(x) as a route.
            .map(scim_value_strings)
            .unwrap_or_default()
    }

    pub(crate) fn text(&self, attr: Attribute) -> String {
        self.values(&attr).join(", ")
    }

    pub(crate) fn text_or(&self, attr: Attribute, default: &str) -> String {
        let text = self.text(attr);
        if text.is_empty() {
            default.to_string()
        } else {
            text
        }
    }

    pub(crate) fn has(&self, attr: Attribute) -> bool {
        self.attrs.contains_key(&attr)
    }

    pub(crate) fn has_class(&self, class: EntryClass) -> bool {
        let class = class.to_string();
        self.values(&Attribute::Class).contains(&class)
    }

    pub(crate) fn can_read(&self, attr: Attribute) -> bool {
        self.access.search.check(&attr)
    }

    /// Writing a field purges the old values, so it needs both modify rights.
    pub(crate) fn can_write(&self, attr: Attribute) -> bool {
        self.can_rw
            && self.access.modify_present.check(&attr)
            && self.access.modify_remove.check(&attr)
    }

    pub(crate) fn can_add(&self, attr: Attribute) -> bool {
        self.can_rw && self.access.modify_present.check(&attr)
    }

    pub(crate) fn can_remove(&self, attr: Attribute) -> bool {
        self.can_rw && self.access.modify_remove.check(&attr)
    }

    pub(crate) fn can_delete(&self) -> bool {
        self.can_rw && self.access.delete
    }

    pub(crate) fn form(
        &self,
        id: &'static str,
        action: String,
        specs: &[FieldSpec],
    ) -> AttrFormPartial {
        let fields: Vec<FieldView> = specs
            .iter()
            .filter(|spec| self.can_read(spec.attr.clone()))
            .map(|spec| {
                let values = self.values(&spec.attr);
                let (value, hint) = match spec.kind {
                    FieldKind::Multi => (values.join("\n"), spec.hint.to_string()),
                    FieldKind::WriteOnly => {
                        let current = if values.is_empty() {
                            "Not set.".to_string()
                        } else {
                            format!("Currently: {}.", values.join(", "))
                        };
                        (String::new(), format!("{current} {}", spec.hint))
                    }
                    _ => (
                        values.into_iter().next().unwrap_or_default(),
                        spec.hint.to_string(),
                    ),
                };
                FieldView {
                    name: spec.attr.to_string(),
                    label: spec.label,
                    kind: spec.kind,
                    value,
                    hint,
                    writable: self.can_write(spec.attr.clone()),
                }
            })
            .collect();
        let writable = fields.iter().any(|field| field.writable);
        AttrFormPartial {
            id,
            action,
            fields,
            can_unlock: self.can_unlock,
            writable,
        }
    }
}

pub(crate) fn scim_value_strings(value: &ScimValueKanidm) -> Vec<String> {
    match value {
        ScimValueKanidm::Bool(v) => vec![v.to_string()],
        ScimValueKanidm::Uint32(v) => vec![v.to_string()],
        ScimValueKanidm::Int64(v) | ScimValueKanidm::Integer(v) => vec![v.to_string()],
        ScimValueKanidm::Uint64(v) => vec![v.to_string()],
        ScimValueKanidm::Decimal(v) => vec![v.to_string()],
        ScimValueKanidm::String(v) => vec![v.clone()],
        ScimValueKanidm::DateTime(v) => vec![format_datetime(v)],
        ScimValueKanidm::Reference(v) => vec![v.to_string()],
        ScimValueKanidm::Uuid(v) => vec![v.to_string()],
        ScimValueKanidm::EntryReference(v) => vec![v.value.clone()],
        ScimValueKanidm::EntryReferences(v) => v.iter().map(|r| r.value.clone()).collect(),
        ScimValueKanidm::ArrayString(v) => v.clone(),
        ScimValueKanidm::ArrayDateTime(v) => v.iter().map(format_datetime).collect(),
        ScimValueKanidm::ArrayUuid(v) => v.iter().map(Uuid::to_string).collect(),
        ScimValueKanidm::Mail(v) => {
            // The first value written becomes the primary address.
            let mut mails: Vec<_> = v.iter().collect();
            mails.sort_by_key(|mail| !mail.primary);
            mails.into_iter().map(|mail| mail.value.clone()).collect()
        }
        _ => Vec::new(),
    }
}

pub(crate) fn format_datetime(datetime: &time::OffsetDateTime) -> String {
    datetime
        .format(&Rfc3339)
        .unwrap_or_else(|_| datetime.to_string())
}

pub(crate) fn uat_can_rw(client_auth_info: &ClientAuthInfo) -> bool {
    client_auth_info
        .pre_validated_uat()
        .map(uat_privileges_active)
        .unwrap_or(false)
}

fn query(attrs: &[Attribute]) -> ScimEntryGetQuery {
    let mut attributes: Vec<Attribute> = attrs.to_vec();
    if !attributes.contains(&Attribute::Class) {
        attributes.push(Attribute::Class);
    }
    ScimEntryGetQuery {
        attributes: Some(attributes),
        ext_access_check: true,
        sort_by: Some(Attribute::Name),
        ..Default::default()
    }
}

pub(crate) async fn fetch_entry(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    id: String,
    class: EntryClass,
    attrs: &[Attribute],
) -> Result<AdminEntry, OperationError> {
    let mut query = query(attrs);
    query.sort_by = None;
    let entry = state
        .qe_r_ref
        .scim_entry_id_get(client_auth_info.clone(), kopid.eventid, id, class, query)
        .await?;
    AdminEntry::from_scim(entry, uat_can_rw(client_auth_info)).ok_or(OperationError::InvalidState)
}

pub(crate) async fn search_entries(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    class: EntryClass,
    attrs: &[Attribute],
) -> Result<Vec<AdminEntry>, OperationError> {
    let filter = ScimFilter::Equal(Attribute::Class.into(), class.into());
    let can_rw = uat_can_rw(client_auth_info);
    let list = state
        .qe_r_ref
        .scim_entry_search(
            client_auth_info.clone(),
            kopid.eventid,
            filter,
            query(attrs),
        )
        .await?;
    Ok(list
        .resources
        .into_iter()
        .filter_map(|entry| AdminEntry::from_scim(entry, can_rw))
        .collect())
}

/// An admin page, for the sidebar and the controls a viewer is offered there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Section {
    Persons,
    Groups,
    ServiceAccounts,
    Applications,
    Oauth2,
    Domain,
    RecycleBin,
}

impl Section {
    /// The builtin groups whose access controls the section's page uses.
    fn roles(self) -> &'static [Uuid] {
        match self {
            Section::Persons => &[
                UUID_IDM_PEOPLE_ADMINS,
                UUID_IDM_PEOPLE_ON_BOARDING,
                UUID_IDM_PEOPLE_PII_READ,
                UUID_IDM_SERVICE_DESK,
                UUID_IDM_UNIX_ADMINS,
            ],
            Section::Groups => &[
                UUID_IDM_GROUP_ADMINS,
                UUID_IDM_UNIX_ADMINS,
                UUID_IDM_ACCOUNT_POLICY_ADMINS,
            ],
            Section::ServiceAccounts => &[UUID_IDM_SERVICE_ACCOUNT_ADMINS, UUID_IDM_UNIX_ADMINS],
            Section::Applications => &[UUID_IDM_APPLICATION_ADMINS],
            Section::Oauth2 => &[UUID_IDM_OAUTH2_ADMINS, UUID_IDM_OAUTH2_CLIENT_ADMINS],
            Section::Domain => &[
                UUID_DOMAIN_ADMINS,
                UUID_SYSTEM_ADMINS,
                UUID_IDM_ACCOUNT_POLICY_ADMINS,
            ],
            Section::RecycleBin => &[UUID_IDM_RECYCLE_BIN_ADMINS],
        }
    }

    /// The builtin groups the section's create access control names.
    fn creators(self) -> &'static [Uuid] {
        match self {
            Section::Persons => &[UUID_IDM_PEOPLE_ADMINS, UUID_IDM_PEOPLE_ON_BOARDING],
            Section::Groups => &[UUID_IDM_GROUP_ADMINS],
            Section::ServiceAccounts => &[UUID_IDM_SERVICE_ACCOUNT_ADMINS],
            Section::Applications => &[UUID_IDM_APPLICATION_ADMINS],
            Section::Oauth2 => &[UUID_IDM_OAUTH2_ADMINS],
            Section::Domain | Section::RecycleBin => &[],
        }
    }
}

/// The admin sections listed in the sidebar.
#[derive(Clone, Debug)]
pub(crate) struct AdminSections {
    pub persons: bool,
    pub groups: bool,
    pub service_accounts: bool,
    pub applications: bool,
    pub oauth2: bool,
    pub domain: bool,
    pub recycle_bin: bool,
}

/// What the current session holds. Effective access tells which entries and attributes a
/// session may change, but not whether it may create entries, nor what elevating a read-only
/// session would grant: the builtin admin groups it belongs to stand in for those.
pub(crate) struct Viewer {
    groups: BTreeSet<Uuid>,
    can_rw: bool,
    could_rw: bool,
}

impl Viewer {
    pub(crate) async fn load(
        state: &ServerState,
        kopid: &KOpId,
        client_auth_info: &ClientAuthInfo,
    ) -> Self {
        let uat = client_auth_info.pre_validated_uat().ok();
        let can_rw = uat.map(uat_privileges_active).unwrap_or(false);
        let could_rw = uat.map(uat_privileges_possible).unwrap_or(false);
        let member_of = match uat {
            Some(uat) => fetch_entry(
                state,
                kopid,
                client_auth_info,
                uat.uuid.to_string(),
                EntryClass::Account,
                &[Attribute::MemberOf],
            )
            .await
            .ok(),
            None => None,
        };
        let groups = match member_of
            .as_ref()
            .and_then(|entry| entry.attrs.get(&Attribute::MemberOf))
        {
            Some(ScimValueKanidm::EntryReferences(groups)) => {
                groups.iter().map(|group| group.uuid).collect()
            }
            _ => BTreeSet::new(),
        };
        Viewer {
            groups,
            can_rw,
            could_rw,
        }
    }

    fn holds_any(&self, roles: &[Uuid]) -> bool {
        roles.iter().any(|role| self.groups.contains(role))
    }

    pub(crate) fn uses(&self, section: Section) -> bool {
        self.holds_any(section.roles())
    }

    pub(crate) fn can_create(&self, section: Section) -> bool {
        self.can_rw && self.holds_any(section.creators())
    }

    pub(crate) fn can_unlock(&self, section: Section) -> bool {
        !self.can_rw && self.could_rw && self.uses(section)
    }

    pub(crate) fn sections(&self) -> AdminSections {
        AdminSections {
            persons: self.uses(Section::Persons),
            groups: self.uses(Section::Groups),
            service_accounts: self.uses(Section::ServiceAccounts),
            applications: self.uses(Section::Applications),
            oauth2: self.uses(Section::Oauth2),
            domain: self.uses(Section::Domain),
            recycle_bin: self.uses(Section::RecycleBin),
        }
    }
}

/// Fails unless `uuid` is a visible entry of `class`, for the server APIs that take no class
/// filter.
pub(crate) async fn ensure_class(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    uuid: Uuid,
    class: EntryClass,
) -> Result<(), OperationError> {
    fetch_entry(
        state,
        kopid,
        client_auth_info,
        uuid.to_string(),
        class,
        &[Attribute::Uuid],
    )
    .await
    .map(|_| ())
}

pub(crate) fn entry_filter(uuid: Uuid, class: EntryClass) -> Filter<FilterInvalid> {
    filter_all!(f_and!([
        f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
        f_eq(Attribute::Class, class.into())
    ]))
}

fn last_value<'a>(form: &'a [(String, String)], key: &str) -> Option<&'a str> {
    form.iter()
        .rev()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

/// Sets the attributes of `specs` that the form changed, in a single modification. A field
/// left out of the form is kept, an emptied one is purged. A `clear` key purges the named
/// attribute, for fields that can not show their value.
pub(crate) async fn save_fields(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    entry_uuid: Uuid,
    class: EntryClass,
    specs: &[FieldSpec],
    form: &[(String, String)],
) -> Result<(), OperationError> {
    let attrs: Vec<Attribute> = specs.iter().map(|spec| spec.attr.clone()).collect();
    let entry = fetch_entry(
        state,
        kopid,
        client_auth_info,
        entry_uuid.to_string(),
        class.clone(),
        &attrs,
    )
    .await?;

    let cleared: BTreeSet<&str> = form
        .iter()
        .filter(|(name, _)| name == "clear")
        .map(|(_, value)| value.as_str())
        .collect();

    let mut update = ProtoEntry {
        attrs: BTreeMap::new(),
    };
    for spec in specs {
        let name = spec.attr.to_string();
        if cleared.contains(name.as_str()) {
            update.attrs.insert(name, Vec::new());
            continue;
        }
        let Some(raw) = last_value(form, &name) else {
            continue;
        };
        let new: Vec<String> = match spec.kind {
            FieldKind::Multi => raw
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_string)
                .collect(),
            _ => Some(raw.trim())
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .into_iter()
                .collect(),
        };
        if spec.kind == FieldKind::WriteOnly && new.is_empty() {
            continue;
        }
        if new != entry.values(&spec.attr) {
            update.attrs.insert(name, new);
        }
    }

    if update.attrs.is_empty() {
        return Ok(());
    }

    state
        .qe_w_ref
        .handle_internalpatch(
            client_auth_info.clone(),
            entry_filter(entry_uuid, class),
            update,
            kopid.eventid,
        )
        .await
}

/// Sets the image of the entries matched by `filter` from a multipart form, or removes it
/// when `multipart` is `None`.
pub(crate) async fn update_image(
    state: &ServerState,
    kopid: &KOpId,
    domain_info: &DomainInfoRead,
    client_auth_info: ClientAuthInfo,
    filter: Filter<FilterInvalid>,
    multipart: Option<axum::extract::Multipart>,
) -> Response {
    let image = match multipart {
        Some(multipart) => match image_from_multipart(multipart).await {
            Ok(Some(image)) => Some(image),
            Ok(None) | Err(_) => {
                return error_toast(
                    kopid,
                    domain_info,
                    OperationError::InvalidAttribute(
                        "Upload a PNG, JPEG, GIF, SVG or WebP image.".to_string(),
                    ),
                )
            }
        },
        None => None,
    };
    let result = state
        .qe_w_ref
        .handle_image_update(client_auth_info, filter, image)
        .await;
    toast_result(kopid, domain_info, result)
}

/// An error shown as a toast, leaving the page as it is. Errors that end the session still
/// go through [HtmxError].
pub(crate) fn error_toast(
    kopid: &KOpId,
    domain_info: &DomainInfoRead,
    err: OperationError,
) -> Response {
    match err {
        OperationError::NotAuthenticated
        | OperationError::SessionExpired
        | OperationError::InvalidSessionState => {
            HtmxError::new(kopid, err, domain_info.clone()).into_response()
        }
        err => (
            HxReswap(SwapOption::None),
            ErrorToastPartial {
                err_code: err,
                operation_id: kopid.eventid,
            },
        )
            .into_response(),
    }
}

pub(crate) fn saved_toast() -> Response {
    (HxReswap(SwapOption::None), SavedToast {}).into_response()
}

pub(crate) fn toast_result(
    kopid: &KOpId,
    domain_info: &DomainInfoRead,
    result: Result<(), OperationError>,
) -> Response {
    match result {
        Ok(()) => saved_toast(),
        Err(err) => error_toast(kopid, domain_info, err),
    }
}

/// Replaces the page content with `partial`, for changes that alter what the page lists.
pub(crate) fn rerender(partial: impl IntoResponse) -> Response {
    (
        HxRetarget("#main".to_string()),
        HxReswap(SwapOption::InnerHtml),
        partial,
    )
        .into_response()
}
