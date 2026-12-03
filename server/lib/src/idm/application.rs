use super::ldap::{LdapBoundToken, LdapSession};
use crate::{
    credential::apppwd::ApplicationPassword,
    idm::{
        account::Account,
        event::LdapApplicationAuthEvent,
        server::{
            IdmServerAuthTransaction, IdmServerProxyReadTransaction,
            IdmServerProxyWriteTransaction, IdmServerTransaction,
        },
    },
    prelude::*,
    utils::readable_password_from_random,
};
use concread::cowcell::*;
use hashbrown::HashMap;
use kanidm_proto::internal::{ImageValue, OperationError};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct Application {
    pub uuid: Uuid,
    pub name: String,
    pub linked_group: Uuid,
}

impl Application {
    #[cfg(test)]
    pub(crate) fn try_from_entry_ro(
        value: &Entry<EntrySealed, EntryCommitted>,
        _qs: &mut QueryServerReadTransaction,
    ) -> Result<Self, OperationError> {
        if !value.attribute_equality(Attribute::Class, &EntryClass::Application.to_partialvalue()) {
            return Err(OperationError::MissingClass(ENTRYCLASS_APPLICATION.into()));
        }

        let uuid = value.get_uuid();

        let name = value
            .get_ava_single_iname(Attribute::Name)
            .map(|s| s.to_string())
            .ok_or_else(|| OperationError::MissingAttribute(Attribute::Name))?;

        let linked_group = value
            .get_ava_single_refer(Attribute::LinkedGroup)
            .ok_or_else(|| OperationError::MissingAttribute(Attribute::LinkedGroup))?;

        Ok(Application {
            name,
            uuid,
            linked_group,
        })
    }
}

#[derive(Clone)]
struct LdapApplicationsInner {
    set: HashMap<String, Application>,
}

pub struct LdapApplications {
    inner: CowCell<LdapApplicationsInner>,
}

pub struct LdapApplicationsReadTransaction {
    inner: CowCellReadTxn<LdapApplicationsInner>,
}

pub struct LdapApplicationsWriteTransaction<'a> {
    inner: CowCellWriteTxn<'a, LdapApplicationsInner>,
}

impl LdapApplicationsWriteTransaction<'_> {
    pub fn reload(&mut self, value: Vec<Arc<EntrySealedCommitted>>) -> Result<(), OperationError> {
        let app_set: Result<HashMap<_, _>, _> = value
            .into_iter()
            .map(|ent| {
                if !ent.attribute_equality(Attribute::Class, &EntryClass::Application.into()) {
                    error!("Missing class application");
                    return Err(OperationError::InvalidEntryState);
                }

                let uuid = ent.get_uuid();
                let name = ent
                    .get_ava_single_iname(Attribute::Name)
                    .map(str::to_string)
                    .ok_or(OperationError::InvalidValueState)?;

                let linked_group = ent
                    .get_ava_single_refer(Attribute::LinkedGroup)
                    .ok_or(OperationError::InvalidValueState)?;

                let app = Application {
                    uuid,
                    name: name.clone(),
                    linked_group,
                };

                Ok((name, app))
            })
            .collect();

        let new_inner = LdapApplicationsInner { set: app_set? };
        self.inner.replace(new_inner);

        Ok(())
    }

    pub fn commit(self) {
        self.inner.commit();
    }
}

impl LdapApplications {
    pub fn read(&self) -> LdapApplicationsReadTransaction {
        LdapApplicationsReadTransaction {
            inner: self.inner.read(),
        }
    }

    pub fn write(&self) -> LdapApplicationsWriteTransaction<'_> {
        LdapApplicationsWriteTransaction {
            inner: self.inner.write(),
        }
    }
}

impl TryFrom<Vec<Arc<EntrySealedCommitted>>> for LdapApplications {
    type Error = OperationError;

    fn try_from(value: Vec<Arc<EntrySealedCommitted>>) -> Result<Self, Self::Error> {
        let apps = LdapApplications {
            inner: CowCell::new(LdapApplicationsInner {
                set: HashMap::new(),
            }),
        };

        let mut apps_wr = apps.write();
        apps_wr.reload(value)?;
        apps_wr.commit();
        Ok(apps)
    }
}

impl IdmServerAuthTransaction<'_> {
    pub async fn application_auth_ldap(
        &mut self,
        lae: &LdapApplicationAuthEvent,
        ct: Duration,
    ) -> Result<Option<LdapBoundToken>, OperationError> {
        let usr_entry = self.get_qs_txn().internal_search_uuid(lae.target)?;

        let account: Account =
            Account::try_from_entry_ro(&usr_entry, &mut self.qs_read).map_err(|e| {
                error!("Failed to search account {:?}", e);
                e
            })?;

        if account.is_anonymous() {
            return Err(OperationError::InvalidUuid);
        }

        if !account.is_within_valid_time(ct) {
            security_info!("Account has expired or is not yet valid, not allowing to proceed");
            return Err(OperationError::SessionExpired);
        }

        let application = self
            .applications
            .inner
            .set
            .get(&lae.application)
            .ok_or_else(|| {
                info!("Application {:?} not found", lae.application);
                OperationError::NoMatchingEntries
            })?;

        // Check linked group membership
        let is_memberof = usr_entry
            .get_ava_refer(Attribute::MemberOf)
            .map(|member_of_set| member_of_set.contains(&application.linked_group))
            .unwrap_or_default();

        if !is_memberof {
            debug!(
                "User {:?} not member of application {}:{:?} linked group {:?}",
                account.uuid, application.name, application.uuid, application.linked_group,
            );
            return Ok(None);
        }

        match account.verify_application_password(application, lae.cleartext.as_str())? {
            Some(_) => {
                let session_id = Uuid::new_v4();
                security_info!(
                    "Starting session {} for {} {} with application {}:{:?}",
                    session_id,
                    account.spn(),
                    account.uuid,
                    application.name,
                    application.uuid,
                );

                Ok(Some(LdapBoundToken {
                    spn: account.spn().into(),
                    session_id,
                    effective_session: LdapSession::UnixBind(account.uuid),
                }))
            }
            None => {
                security_info!("Account does not have a configured application password.");
                Ok(None)
            }
        }
    }
}

#[derive(Debug)]
pub struct GenerateApplicationPasswordEvent {
    pub ident: Identity,
    pub target: Uuid,
    pub application: Uuid,
    pub label: String,
    /// Also keep the NT hash, for Samba applications only.
    pub store_nt_hash: bool,
}

impl GenerateApplicationPasswordEvent {
    pub fn from_parts(
        ident: Identity,
        target: Uuid,
        application: Uuid,
        label: String,
        store_nt_hash: bool,
    ) -> Result<Self, OperationError> {
        Ok(GenerateApplicationPasswordEvent {
            ident,
            target,
            application,
            label,
            store_nt_hash,
        })
    }

    pub fn new_internal(target: Uuid, application: Uuid, label: String) -> Self {
        GenerateApplicationPasswordEvent {
            ident: Identity::from_internal(),
            target,
            application,
            label,
            store_nt_hash: false,
        }
    }
}

/// An LDAP application the identity is allowed to bind to, with the identity's
/// passwords for it.
#[derive(Debug, Clone)]
pub struct LdapApplicationSummary {
    pub uuid: Uuid,
    pub name: String,
    pub display_name: String,
    /// The application serves a Samba domain, so its passwords may store NT hashes.
    pub samba: bool,
    pub has_image: bool,
    /// Where the application itself is opened, when its admins set one.
    pub url: Option<String>,
    pub passwords: Vec<ApplicationPasswordSummary>,
}

impl LdapApplicationSummary {
    pub fn has_nt_hash(&self) -> bool {
        self.passwords.iter().any(|pwd| pwd.nt_hash)
    }
}

#[derive(Debug, Clone)]
pub struct ApplicationPasswordSummary {
    pub uuid: Uuid,
    pub label: String,
    pub nt_hash: bool,
}

impl IdmServerProxyReadTransaction<'_> {
    /// Lists the LDAP applications whose linked group the identity is a member of.
    #[instrument(level = "debug", skip_all)]
    pub fn list_ldap_applications(
        &mut self,
        ident: &Identity,
    ) -> Result<Vec<LdapApplicationSummary>, OperationError> {
        let ident_uuid = ident.get_uuid();
        let app_entries = self.member_ldap_applications(ident, None)?;

        let self_filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(ident_uuid)));
        let self_entries =
            self.qs_read
                .impersonate_search_ext(self_filter.clone(), self_filter, ident)?;
        let passwords = self_entries
            .first()
            .and_then(|entry| entry.get_ava_application_password(Attribute::ApplicationPassword));

        let mut apps: Vec<LdapApplicationSummary> = app_entries
            .iter()
            .filter_map(|entry| {
                let uuid = entry.get_uuid();
                let name = entry.get_ava_single_iname(Attribute::Name)?.to_string();
                let display_name = entry
                    .get_ava_single_utf8(Attribute::DisplayName)
                    .map(str::to_string)
                    .unwrap_or_else(|| name.clone());
                let mut app_passwords: Vec<ApplicationPasswordSummary> = passwords
                    .and_then(|map| map.get(&uuid))
                    .map(|aps| {
                        aps.iter()
                            .map(|ap| ApplicationPasswordSummary {
                                uuid: ap.uuid,
                                label: ap.label.clone(),
                                nt_hash: ap.nt_hash.is_some(),
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                app_passwords.sort_unstable_by(|a, b| a.label.cmp(&b.label));

                let samba = entry
                    .get_ava_single_utf8(Attribute::SambaDomainSid)
                    .is_some();

                Some(LdapApplicationSummary {
                    uuid,
                    name,
                    display_name,
                    samba,
                    has_image: entry.get_ava_single_image(Attribute::Image).is_some(),
                    url: entry
                        .get_ava_single_url(Attribute::ApplicationUrl)
                        .map(|url| url.to_string()),
                    passwords: app_passwords,
                })
            })
            .collect();

        apps.sort_unstable_by(|a, b| a.display_name.cmp(&b.display_name));
        Ok(apps)
    }

    /// The image of an LDAP application the identity may bind to.
    pub fn ldap_application_image(
        &mut self,
        ident: &Identity,
        name: &str,
    ) -> Result<Option<ImageValue>, OperationError> {
        Ok(self
            .member_ldap_applications(ident, Some(name))?
            .first()
            .and_then(|entry| entry.get_ava_single_image(Attribute::Image)))
    }

    fn member_ldap_applications(
        &mut self,
        ident: &Identity,
        name: Option<&str>,
    ) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
        let Some(ident_mo) = ident.get_memberof() else {
            return Ok(Vec::with_capacity(0));
        };
        if ident_mo.is_empty() {
            return Ok(Vec::with_capacity(0));
        }

        // Persons have no search access on applications, but membership of the
        // linked group is precisely what entitles them to know about it.
        let mut conditions = vec![
            f_eq(Attribute::Class, EntryClass::Application.into()),
            f_or(
                ident_mo
                    .iter()
                    .copied()
                    .map(|uuid| f_eq(Attribute::LinkedGroup, PartialValue::Refer(uuid)))
                    .collect(),
            ),
        ];
        if let Some(name) = name {
            conditions.push(f_eq(Attribute::Name, PartialValue::new_iname(name)));
        }
        self.qs_read.internal_search(filter!(f_and(conditions)))
    }
}

impl IdmServerProxyWriteTransaction<'_> {
    #[instrument(level = "debug", skip_all)]
    pub fn generate_application_password(
        &mut self,
        ev: &GenerateApplicationPasswordEvent,
    ) -> Result<(String, Uuid), OperationError> {
        let nt_hash_set_at = if ev.store_nt_hash {
            self.check_nt_hash_allowed(ev)?;
            Some(self.qs_write.get_curtime())
        } else {
            None
        };

        // This is intended to be read/copied by a human
        let cleartext = readable_password_from_random();
        let policy = self.crypto_policy();

        let ap = ApplicationPassword::new(
            ev.application,
            ev.label.as_str(),
            cleartext.as_str(),
            policy,
            nt_hash_set_at,
        )
        .inspect_err(|err| {
            error!(
                ?err,
                "Unable to generate application password. This is a BUG!!!"
            )
        })?;

        let ap_uuid = ap.uuid;
        let vap = Value::ApplicationPassword(ap);
        let modlist = ModifyList::new_append(Attribute::ApplicationPassword, vap);

        // Apply it
        self.qs_write
            .impersonate_modify(
                // Filter as executed
                &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(ev.target))),
                // Filter as intended (acp)
                &filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(ev.target))),
                &modlist,
                // Provide the event to impersonate
                &ev.ident,
            )
            .inspect_err(|err| error!(?err))
            .map(|_| (cleartext, ap_uuid))
    }

    /// NT hashes are only kept for Samba applications, and at most once per user
    /// and application since Samba reads a single sambaNTPassword value.
    fn check_nt_hash_allowed(
        &mut self,
        ev: &GenerateApplicationPasswordEvent,
    ) -> Result<(), OperationError> {
        let app_entry = self.qs_write.internal_search_uuid(ev.application)?;
        if app_entry
            .get_ava_single_utf8(Attribute::SambaDomainSid)
            .is_none()
        {
            return Err(OperationError::InvalidAttribute(
                "this application is not configured for Samba".to_string(),
            ));
        }

        let target_entry = self.qs_write.internal_search_uuid(ev.target)?;
        let other_hashed = target_entry
            .get_ava_application_password(Attribute::ApplicationPassword)
            .and_then(|map| map.get(&ev.application))
            .is_some_and(|aps| {
                aps.iter()
                    .any(|ap| ap.nt_hash.is_some() && ap.label != ev.label)
            });
        if other_hashed {
            return Err(OperationError::InvalidAttribute(
                "only one Samba compatible password is allowed per application".to_string(),
            ));
        }
        Ok(())
    }

    fn find_application_password(
        &mut self,
        target: Uuid,
        apppwd_id: Uuid,
    ) -> Result<(ApplicationPassword, Vec<ApplicationPassword>), OperationError> {
        let entry = self.qs_write.internal_search_uuid(target)?;
        let map = entry
            .get_ava_application_password(Attribute::ApplicationPassword)
            .ok_or(OperationError::NoMatchingEntries)?;
        let siblings = map
            .values()
            .find(|aps| aps.iter().any(|ap| ap.uuid == apppwd_id))
            .ok_or(OperationError::NoMatchingEntries)?;
        let found = siblings
            .iter()
            .find(|ap| ap.uuid == apppwd_id)
            .cloned()
            .ok_or(OperationError::NoMatchingEntries)?;
        Ok((found, siblings.clone()))
    }

    /// Changes the label of an application password, keeping its secret.
    #[instrument(level = "debug", skip_all)]
    pub fn application_password_rename(
        &mut self,
        ident: &Identity,
        target: Uuid,
        apppwd_id: Uuid,
        label: &str,
    ) -> Result<(), OperationError> {
        let label = label.trim();
        if label.is_empty() {
            return Err(OperationError::EmptyRequest);
        }

        let (mut ap, siblings) = self.find_application_password(target, apppwd_id)?;
        // Labels are the identity of a password within an application: a duplicate
        // would silently overwrite the other password's secret on insert.
        if siblings
            .iter()
            .any(|other| other.uuid != apppwd_id && other.label == label)
        {
            return Err(OperationError::InvalidAttribute(
                "an application password with this label already exists".to_string(),
            ));
        }
        ap.label = label.to_string();

        let modlist = ModifyList::new_list(vec![
            Modify::Removed(
                Attribute::ApplicationPassword,
                PartialValue::Uuid(apppwd_id),
            ),
            Modify::Present(
                Attribute::ApplicationPassword,
                Value::ApplicationPassword(ap),
            ),
        ]);

        self.qs_write
            .impersonate_modify(
                &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
                &filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
                &modlist,
                ident,
            )
            .inspect_err(|err| error!(?err))
    }

    /// Replaces the secret of an application password, keeping its label and uuid.
    /// Returns the new cleartext secret.
    #[instrument(level = "debug", skip_all)]
    pub fn application_password_regenerate(
        &mut self,
        ident: &Identity,
        target: Uuid,
        apppwd_id: Uuid,
    ) -> Result<String, OperationError> {
        let (ap, _) = self.find_application_password(target, apppwd_id)?;
        let ev = GenerateApplicationPasswordEvent {
            ident: ident.clone(),
            target,
            application: ap.application,
            label: ap.label,
            store_nt_hash: ap.nt_hash.is_some(),
        };
        // Generating with an existing label overwrites that password's secret.
        self.generate_application_password(&ev)
            .map(|(cleartext, _)| cleartext)
    }

    #[instrument(level = "debug", skip_all)]
    pub fn application_password_delete(
        &mut self,
        ident: &Identity,
        target: Uuid,
        apppwd_id: Uuid,
    ) -> Result<(), OperationError> {
        let modlist = ModifyList::new_remove(
            Attribute::ApplicationPassword,
            PartialValue::Uuid(apppwd_id),
        );

        self.qs_write
            .impersonate_modify(
                // Filter as executed
                &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
                // Filter as intended (acp)
                &filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
                &modlist,
                ident,
            )
            .inspect_err(|err| error!(?err))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        event::CreateEvent,
        idm::{
            account::Account,
            application::{Application, GenerateApplicationPasswordEvent},
            server::IdmServerTransaction,
            serviceaccount::{DestroyApiTokenEvent, GenerateApiTokenEvent},
        },
        prelude::*,
    };
    use compact_jwt::{dangernoverify::JwsDangerReleaseWithoutVerify, JwsVerifier};
    use kanidm_proto::internal::ApiToken as ProtoApiToken;
    use std::time::Duration;

    const TEST_CURRENT_TIME: u64 = 6000;

    // Tests it is not possible to create an application without the linked group attribute
    #[idm_test]
    async fn test_idm_application_no_linked_group(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        let ct = Duration::from_secs(TEST_CURRENT_TIME);
        let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();

        let test_entry_uuid = Uuid::new_v4();

        let e1 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::ServiceAccount.to_value()),
            (Attribute::Class, EntryClass::Application.to_value()),
            (Attribute::DisplayName, Value::new_utf8s("Application")),
            (Attribute::Name, Value::new_iname("test_app_name")),
            (Attribute::Uuid, Value::Uuid(test_entry_uuid)),
            (Attribute::Description, Value::new_utf8s("test_app_desc")),
            (
                Attribute::DisplayName,
                Value::new_utf8s("test_app_dispname")
            )
        );

        let ce = CreateEvent::new_internal(vec![e1]);
        let cr = idms_prox_write.qs_write.create(&ce);
        assert!(cr.is_err());
    }

    // Tests creating an application with a real linked group attribute
    #[idm_test]
    async fn test_idm_application_linked_group(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        let test_entry_name = "test_app_name";
        let test_entry_uuid = Uuid::new_v4();
        let test_grp_name = "testgroup1";
        let test_grp_uuid = Uuid::new_v4();

        {
            let mut idms_prox_write = idms.proxy_write(duration_from_epoch_now()).await.unwrap();

            let e1 = entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname(test_grp_name)),
                (Attribute::Uuid, Value::Uuid(test_grp_uuid))
            );

            let e2 = entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::ServiceAccount.to_value()),
                (Attribute::Class, EntryClass::Application.to_value()),
                (Attribute::Name, Value::new_iname(test_entry_name)),
                (Attribute::Uuid, Value::Uuid(test_entry_uuid)),
                (Attribute::Description, Value::new_utf8s("test_app_desc")),
                (
                    Attribute::DisplayName,
                    Value::new_utf8s("test_app_dispname")
                ),
                (Attribute::LinkedGroup, Value::Refer(test_grp_uuid))
            );

            let ce = CreateEvent::new_internal(vec![e1, e2]);
            let cr = idms_prox_write.qs_write.create(&ce);
            assert!(cr.is_ok());

            let cr = idms_prox_write.qs_write.commit();
            assert!(cr.is_ok());
        }

        {
            let mut idms_prox_read = idms.proxy_read().await.unwrap();
            let app = idms_prox_read
                .qs_read
                .internal_search_uuid(test_entry_uuid)
                .and_then(|entry| {
                    Application::try_from_entry_ro(&entry, &mut idms_prox_read.qs_read)
                })
                .map_err(|e| {
                    trace!("Error: {:?}", e);
                    e
                });
            assert!(app.is_ok());

            let app = app.unwrap();
            assert_eq!(app.name, "test_app_name");
            assert_eq!(app.uuid, test_entry_uuid);
            assert_eq!(app.linked_group, test_grp_uuid);
        }

        // Test reference integrity. An attempt to remove a linked group blocks
        // the group being deleted
        {
            let de = DeleteEvent::new_internal_invalid(filter!(f_eq(
                Attribute::Uuid,
                PartialValue::Uuid(test_grp_uuid)
            )));
            let mut idms_proxy_write = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
            assert!(idms_proxy_write.qs_write.delete(&de).is_err());
        }

        {
            let de = DeleteEvent::new_internal_invalid(filter!(f_eq(
                Attribute::Uuid,
                PartialValue::Uuid(test_entry_uuid)
            )));
            let mut idms_proxy_write = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
            assert!(idms_proxy_write.qs_write.delete(&de).is_ok());
            assert!(idms_proxy_write.qs_write.commit().is_ok());
        }

        {
            let de = DeleteEvent::new_internal_invalid(filter!(f_eq(
                Attribute::Uuid,
                PartialValue::Uuid(test_grp_uuid)
            )));
            let mut idms_proxy_write = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
            assert!(idms_proxy_write.qs_write.delete(&de).is_ok());
            assert!(idms_proxy_write.qs_write.commit().is_ok());
        }
    }

    #[idm_test]
    async fn test_idm_application_delete(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
        let test_usr_name = "testuser1";
        let test_usr_uuid = Uuid::new_v4();
        let test_app_name = "testapp1";
        let test_app_uuid = Uuid::new_v4();
        let test_grp_name = "testgroup1";
        let test_grp_uuid = Uuid::new_v4();

        {
            let ct = duration_from_epoch_now();
            let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();

            let e1 = entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname(test_usr_name)),
                (Attribute::Uuid, Value::Uuid(test_usr_uuid)),
                (Attribute::Description, Value::new_utf8s(test_usr_name)),
                (Attribute::DisplayName, Value::new_utf8s(test_usr_name))
            );

            let e2 = entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname(test_grp_name)),
                (Attribute::Uuid, Value::Uuid(test_grp_uuid)),
                (Attribute::Member, Value::ReferN(test_usr_uuid))
            );

            let e3 = entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::ServiceAccount.to_value()),
                (Attribute::Class, EntryClass::Application.to_value()),
                (Attribute::DisplayName, Value::new_utf8s("Application")),
                (Attribute::Name, Value::new_iname(test_app_name)),
                (Attribute::Uuid, Value::Uuid(test_app_uuid)),
                (Attribute::LinkedGroup, Value::Refer(test_grp_uuid))
            );

            let ce = CreateEvent::new_internal(vec![e1, e2, e3]);
            let cr = idms_prox_write.qs_write.create(&ce);
            assert!(cr.is_ok());

            let ev = GenerateApplicationPasswordEvent {
                ident: Identity::from_internal(),
                target: test_usr_uuid,
                application: test_app_uuid,
                label: "label".to_string(),
                store_nt_hash: false,
            };
            idms_prox_write
                .generate_application_password(&ev)
                .expect("Failed to create application password");

            let cr = idms_prox_write.qs_write.commit();
            assert!(cr.is_ok());
        }

        {
            let mut idms_prox_read = idms.proxy_read().await.unwrap();
            let account = idms_prox_read
                .qs_read
                .internal_search_uuid(test_usr_uuid)
                .and_then(|entry| Account::try_from_entry_ro(&entry, &mut idms_prox_read.qs_read))
                .map_err(|e| {
                    trace!("Error: {:?}", e);
                    e
                })
                .expect("Failed to search for account");

            assert!(account.apps_pwds.values().count() > 0);
        }

        // Test reference integrity. If app is removed linked application passwords must go
        {
            let de = DeleteEvent::new_internal_invalid(filter!(f_eq(
                Attribute::Uuid,
                PartialValue::Uuid(test_app_uuid)
            )));
            let mut idms_proxy_write = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
            assert!(idms_proxy_write.qs_write.delete(&de).is_ok());
            assert!(idms_proxy_write.qs_write.commit().is_ok());
        }

        {
            let mut idms_prox_read = idms.proxy_read().await.unwrap();
            assert!(idms_prox_read
                .qs_read
                .internal_search_uuid(test_app_uuid)
                .is_err());
        }

        {
            let mut idms_prox_read = idms.proxy_read().await.unwrap();
            let account = idms_prox_read
                .qs_read
                .internal_search_uuid(test_usr_uuid)
                .and_then(|entry| Account::try_from_entry_ro(&entry, &mut idms_prox_read.qs_read))
                .map_err(|e| {
                    trace!("Error: {:?}", e);
                    e
                })
                .expect("Failed to search for account");

            assert_eq!(account.apps_pwds.values().count(), 0);
        }
    }

    #[idm_test]
    async fn test_idm_application_password_self_management(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        let test_usr_uuid = Uuid::new_v4();
        let test_app_uuid = Uuid::new_v4();
        let test_grp_uuid = Uuid::new_v4();

        let ct = duration_from_epoch_now();
        let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();

        let e1 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testuser1")),
            (Attribute::Uuid, Value::Uuid(test_usr_uuid)),
            (Attribute::DisplayName, Value::new_utf8s("testuser1"))
        );
        let e2 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(test_grp_uuid)),
            (Attribute::Member, Value::ReferN(test_usr_uuid))
        );
        let e3 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::ServiceAccount.to_value()),
            (Attribute::Class, EntryClass::Application.to_value()),
            (Attribute::DisplayName, Value::new_utf8s("Mail")),
            (Attribute::Name, Value::new_iname("mail")),
            (Attribute::Uuid, Value::Uuid(test_app_uuid)),
            (Attribute::LinkedGroup, Value::Refer(test_grp_uuid))
        );
        let ce = CreateEvent::new_internal(vec![e1, e2, e3]);
        assert!(idms_prox_write.qs_write.create(&ce).is_ok());

        let internal = Identity::from_internal();
        let generate = |label: &str| {
            GenerateApplicationPasswordEvent::new_internal(
                test_usr_uuid,
                test_app_uuid,
                label.to_string(),
            )
        };
        let (first_secret, first_uuid) = idms_prox_write
            .generate_application_password(&generate("first"))
            .expect("Failed to create application password");
        idms_prox_write
            .generate_application_password(&generate("second"))
            .expect("Failed to create application password");

        // A rename must never collide with a sibling label, which would overwrite its secret.
        assert!(matches!(
            idms_prox_write.application_password_rename(
                &internal,
                test_usr_uuid,
                first_uuid,
                "second"
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
        assert!(matches!(
            idms_prox_write.application_password_rename(&internal, test_usr_uuid, first_uuid, "  "),
            Err(OperationError::EmptyRequest)
        ));
        idms_prox_write
            .application_password_rename(&internal, test_usr_uuid, first_uuid, "renamed")
            .expect("Failed to rename application password");

        assert!(idms_prox_write.commit().is_ok());

        async fn verify(idms: &IdmServer, usr: Uuid, app: Uuid, secret: &str) -> bool {
            let mut idms_prox_read = idms.proxy_read().await.unwrap();
            let usr_entry = idms_prox_read
                .qs_read
                .internal_search_uuid(usr)
                .expect("Failed to search user");
            let app_entry = idms_prox_read
                .qs_read
                .internal_search_uuid(app)
                .expect("Failed to search application");
            let account = Account::try_from_entry_ro(&usr_entry, &mut idms_prox_read.qs_read)
                .expect("Invalid account");
            let app = Application::try_from_entry_ro(&app_entry, &mut idms_prox_read.qs_read)
                .expect("Invalid application");
            account
                .verify_application_password(&app, secret)
                .expect("Failed to verify")
                .is_some()
        }

        // Renaming keeps the secret.
        assert!(verify(idms, test_usr_uuid, test_app_uuid, first_secret.as_str()).await);

        let mut idms_prox_write = idms.proxy_write(duration_from_epoch_now()).await.unwrap();
        let new_secret = idms_prox_write
            .application_password_regenerate(&internal, test_usr_uuid, first_uuid)
            .expect("Failed to regenerate application password");
        assert!(idms_prox_write.commit().is_ok());

        assert!(!verify(idms, test_usr_uuid, test_app_uuid, first_secret.as_str()).await);
        assert!(verify(idms, test_usr_uuid, test_app_uuid, new_secret.as_str()).await);

        let mut idms_prox_read = idms.proxy_read().await.unwrap();
        let usr_entry = idms_prox_read
            .qs_read
            .internal_search_uuid(test_usr_uuid)
            .expect("Failed to search user");
        let ident = Identity::from_impersonate_entry_readonly(usr_entry);
        let apps = idms_prox_read
            .list_ldap_applications(&ident)
            .expect("Failed to list applications");
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].uuid, test_app_uuid);
        let labels: Vec<&str> = apps[0].passwords.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(labels, vec!["renamed", "second"]);
        assert_eq!(apps[0].passwords[0].uuid, first_uuid);
    }

    // Test apitoken for application entries
    #[idm_test]
    async fn test_idm_application_api_token(
        idms: &IdmServer,
        _idms_delayed: &mut IdmServerDelayed,
    ) {
        let ct = Duration::from_secs(TEST_CURRENT_TIME);
        let past_grc = Duration::from_secs(TEST_CURRENT_TIME + 1) + AUTH_TOKEN_GRACE_WINDOW;
        let exp = Duration::from_secs(TEST_CURRENT_TIME + 6000);
        let post_exp = Duration::from_secs(TEST_CURRENT_TIME + 6010);
        let mut idms_prox_write = idms.proxy_write(ct).await.unwrap();

        let test_entry_uuid = Uuid::new_v4();
        let test_group_uuid = Uuid::new_v4();

        let e1 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("test_group")),
            (Attribute::Uuid, Value::Uuid(test_group_uuid))
        );

        let e2 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ServiceAccount.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Application.to_value()),
            (Attribute::DisplayName, Value::new_utf8s("Application")),
            (Attribute::Name, Value::new_iname("test_app_name")),
            (Attribute::Uuid, Value::Uuid(test_entry_uuid)),
            (Attribute::Description, Value::new_utf8s("test_app_desc")),
            (Attribute::LinkedGroup, Value::Refer(test_group_uuid))
        );

        let ce = CreateEvent::new_internal(vec![e1, e2]);
        let cr = idms_prox_write.qs_write.create(&ce);
        assert!(cr.is_ok());

        let gte = GenerateApiTokenEvent::new_internal(test_entry_uuid, "TestToken", Some(exp));

        let api_token = idms_prox_write
            .service_account_generate_api_token(&gte, ct)
            .expect("failed to generate new api token");

        trace!(?api_token);

        // Deserialise it.
        let jws_verifier = JwsDangerReleaseWithoutVerify::default();

        let apitoken_inner = jws_verifier
            .verify(&api_token)
            .unwrap()
            .from_json::<ProtoApiToken>()
            .unwrap();

        let ident = idms_prox_write
            .validate_client_auth_info_to_ident(api_token.clone().into(), ct)
            .expect("Unable to verify api token.");

        assert_eq!(ident.get_uuid(), test_entry_uuid);

        // Check the expiry
        assert!(
            idms_prox_write
                .validate_client_auth_info_to_ident(api_token.clone().into(), post_exp)
                .expect_err("Should not succeed")
                == OperationError::SessionExpired
        );

        // Delete session
        let dte =
            DestroyApiTokenEvent::new_internal(apitoken_inner.account_id, apitoken_inner.token_id);
        assert!(idms_prox_write
            .service_account_destroy_api_token(&dte)
            .is_ok());

        // Within gracewindow?
        // This is okay, because we are within the gracewindow.
        let ident = idms_prox_write
            .validate_client_auth_info_to_ident(api_token.clone().into(), ct)
            .expect("Unable to verify api token.");
        assert_eq!(ident.get_uuid(), test_entry_uuid);

        // Past gracewindow?
        assert!(
            idms_prox_write
                .validate_client_auth_info_to_ident(api_token.clone().into(), past_grc)
                .expect_err("Should not succeed")
                == OperationError::SessionExpired
        );

        assert!(idms_prox_write.commit().is_ok());
    }
}
