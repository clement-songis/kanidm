#![allow(clippy::result_large_err)]

use super::{
    accounts::{
        AccountKind, AccountSections, ACCOUNT_SECTION_ATTRIBUTES, POSIX_FIELDS, VALIDITY_FIELDS,
    },
    common::{
        ensure_class, error_toast, fetch_entry, format_datetime, save_fields, toast_result,
        uat_can_rw, AdminEntry, AdminSections, AttrFormPartial, FieldKind, FieldSpec, SavedToast,
        Section, Viewer,
    },
};
use crate::https::{
    errors::WebError,
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    views::{errors::HtmxError, navbar::NavbarCtx, ErrorToastPartial, Urls},
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Path, State},
    response::{IntoResponse, Response},
    Extension,
};
use axum_extra::extract::Form;
use axum_htmx::{HxPushUrl, HxRequest};
use kanidm_proto::{
    attribute::Attribute,
    internal::{OperationError, SchemaError, UserAuthToken},
    scim_v1::{
        client::ScimEntryPostGeneric,
        server::{
            ScimEffectiveAccess, ScimEntryKanidm, ScimListResponse, ScimPerson, ScimReference,
            ScimValueKanidm,
        },
        JsonValue, ScimEntryGetQuery, ScimFilter,
    },
};
use kanidmd_lib::{
    constants::EntryClass,
    filter::{f_eq, Filter},
    idm::authentication::ClientAuthInfo,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};
use uuid::Uuid;

pub const PERSON_ATTRIBUTES: [Attribute; 9] = [
    Attribute::Uuid,
    Attribute::Description,
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::Spn,
    Attribute::Mail,
    Attribute::Class,
    Attribute::EntryManagedBy,
    Attribute::DirectMemberOf,
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
pub(crate) struct PersonsView {
    navbar_ctx: NavbarCtx,
    partial: PersonsPartialView,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_persons_partial.html")]
struct PersonsPartialView {
    persons: Vec<(ScimPerson, ScimEffectiveAccess)>,
    can_rw: bool,
    can_create: bool,
    sections: AdminSections,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct PersonView {
    partial: PersonViewPartial,
    navbar_ctx: NavbarCtx,
    title: String,
}

const PERSON_VIEW_ATTRIBUTES: [Attribute; 10] = [
    Attribute::Uuid,
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::LegalName,
    Attribute::Spn,
    Attribute::Mail,
    Attribute::DirectMemberOf,
    Attribute::AccountValidFrom,
    Attribute::AccountExpire,
    Attribute::AccountSoftlockExpire,
];

const PERSON_DETAIL_FIELDS: [FieldSpec; 4] = [
    FieldSpec::new(Attribute::Name, "Username", FieldKind::Text, ""),
    FieldSpec::new(Attribute::DisplayName, "Display name", FieldKind::Text, ""),
    FieldSpec::new(Attribute::LegalName, "Legal name", FieldKind::Text, ""),
    FieldSpec::new(
        Attribute::Mail,
        "Email addresses",
        FieldKind::Multi,
        "One per line; the first one is the primary address.",
    ),
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_person_view_partial.html")]
pub(crate) struct PersonViewPartial {
    entry: AdminEntry,
    groups: Vec<ScimReference>,
    details_form: AttrFormPartial,
    validity_form: AttrFormPartial,
    account: AccountSections,
    can_reset_credentials: bool,
    can_reset_softlock: bool,
    sections: AdminSections,
}

pub(crate) async fn person_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    uuid: Uuid,
) -> Result<PersonViewPartial, OperationError> {
    let attrs: Vec<Attribute> = PERSON_VIEW_ATTRIBUTES
        .into_iter()
        .chain(ACCOUNT_SECTION_ATTRIBUTES)
        .collect();
    let entry = fetch_entry(
        state,
        kopid,
        client_auth_info,
        uuid.to_string(),
        EntryClass::Person,
        &attrs,
    )
    .await?;
    let viewer = Viewer::load(state, kopid, client_auth_info).await;
    let entry = entry.unlockable(viewer.can_unlock(Section::Persons));
    let groups = match entry.attrs.get(&Attribute::DirectMemberOf) {
        Some(ScimValueKanidm::EntryReferences(groups)) => groups.clone(),
        _ => Vec::new(),
    };
    Ok(PersonViewPartial {
        details_form: entry.form(
            "person-details",
            format!("/ui/api/admin/person/{uuid}/attrs/details"),
            &PERSON_DETAIL_FIELDS,
        ),
        validity_form: entry.form(
            "person-validity",
            format!("/ui/api/admin/person/{uuid}/attrs/validity"),
            &VALIDITY_FIELDS,
        ),
        account: AccountSections::new(AccountKind::Person, &entry),
        can_reset_credentials: entry.can_read(Attribute::PrimaryCredential)
            && entry.can_write(Attribute::PrimaryCredential),
        can_reset_softlock: entry.can_write(Attribute::AccountSoftlockExpire),
        sections: viewer.sections(),
        groups,
        entry,
    })
}

pub(crate) async fn view_person_view_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    let person_partial = person_partial(&state, &kopid, &client_auth_info, uuid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl(format!("/ui/admin/person/{uuid}/view"));
    Ok(if is_htmx {
        (push_url, person_partial).into_response()
    } else {
        let title = format!("Person - {}", person_partial.entry.text(Attribute::Spn));
        (
            push_url,
            PersonView {
                partial: person_partial,
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                title,
            },
        )
            .into_response()
    })
}

pub(crate) async fn save_person_attrs(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((uuid, section)): Path<(Uuid, String)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (class, specs): (EntryClass, &[FieldSpec]) = match section.as_str() {
        "details" => (EntryClass::Person, &PERSON_DETAIL_FIELDS),
        "validity" => (EntryClass::Person, &VALIDITY_FIELDS),
        "posix" => (EntryClass::Person, &POSIX_FIELDS),
        _ => {
            return error_toast(&kopid, &domain_info, OperationError::InvalidRequestState);
        }
    };
    let result = save_fields(&state, &kopid, &client_auth_info, uuid, class, specs, &form).await;
    toast_result(&kopid, &domain_info, result)
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_person_reset_token_partial.html")]
struct ResetTokenPartial {
    url: Option<String>,
    expires: String,
    sent_to: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct ResetTokenForm {
    ttl: u64,
    email: Option<String>,
}

pub(crate) async fn create_reset_token(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ResetTokenForm>,
) -> Response {
    let result = async {
        ensure_class(&state, &kopid, &client_auth_info, uuid, EntryClass::Person).await?;
        state
            .qe_w_ref
            .handle_idmcredentialupdateintent(
                client_auth_info.clone(),
                uuid.to_string(),
                Some(Duration::from_secs(form.ttl)),
                kopid.eventid,
            )
            .await
    }
    .await;
    match result {
        Ok(intent) => {
            let mut url = state.origin.clone();
            url.set_path(Urls::CredReset.as_ref());
            url.query_pairs_mut().append_pair("token", &intent.token);
            ResetTokenPartial {
                url: Some(url.to_string()),
                expires: format_datetime(&intent.expiry_time),
                sent_to: None,
            }
            .into_response()
        }
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

pub(crate) async fn send_reset_token(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ResetTokenForm>,
) -> Response {
    let email = form
        .email
        .map(|email| email.trim().to_string())
        .filter(|email| !email.is_empty());
    let result = async {
        ensure_class(&state, &kopid, &client_auth_info, uuid, EntryClass::Person).await?;
        state
            .qe_w_ref
            .handle_idm_credential_update_intent_send(
                client_auth_info.clone(),
                uuid.to_string(),
                Some(Duration::from_secs(form.ttl)),
                email.clone(),
                kopid.eventid,
            )
            .await
    }
    .await;
    match result {
        Ok(_) => ResetTokenPartial {
            url: None,
            expires: String::new(),
            sent_to: Some(email.unwrap_or_else(|| "the primary address".to_string())),
        }
        .into_response(),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

/// Lifts the softlocks of every credential of the account, as `kanidm person credential
/// softlock-reset` does.
pub(crate) async fn reset_softlock(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> Response {
    #[allow(clippy::disallowed_methods)]
    // Allowed as the softlock expiry is a wall clock time.
    let now = format_datetime(&time::OffsetDateTime::now_utc());
    let result = state
        .qe_w_ref
        .handle_setattribute(
            client_auth_info,
            uuid.to_string(),
            Attribute::AccountSoftlockExpire.to_string(),
            vec![now],
            filter_all!(f_eq(Attribute::Class, EntryClass::Person.into())),
            kopid.eventid,
        )
        .await;
    toast_result(&kopid, &domain_info, result)
}

// TODO: The following variant of PersonEntryResponse includes a toast. But for some reason it
// doesn't work yet.
//#[derive(Template, WebTemplate)]
//#[template(
//    ext = "html",
//    source = "\
//(% include \"admin/admin_person_entry_partial.html\" %)\
//(% include \"admin/saved_toast.html\" %)\
//"
//)]
//struct PersonEntryResponse {
//    person_uuid: Uuid,
//    person_name: String,
//}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_person_entry_partial.html")]
struct PersonEntryResponse {
    person_uuid: Uuid,
    person_name: String,
    person_dname: String,
    can_delete: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AddPersonForm {
    name: String,
    display_name: String,
}

pub(crate) async fn create_person(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Form(query): Form<AddPersonForm>,
) -> axum::response::Result<Response> {
    let name = query.name.to_string();
    let display_name = query.display_name.to_string();

    let entry = ScimEntryPostGeneric {
        attrs: BTreeMap::from([
            (Attribute::Name, JsonValue::String(name.clone())),
            (
                Attribute::DisplayName,
                JsonValue::String(display_name.clone()),
            ),
        ]),
    };

    let creation_result = state
        .qe_w_ref
        .scim_entry_create(
            client_auth_info.clone(),
            kopid.eventid,
            &[EntryClass::Person, EntryClass::Account],
            entry,
        )
        .await;

    info!("Attempting to create user '{name}'");

    match creation_result {
        Ok(scim_entry) => {
            info!("Creation of user '{name}' successful.");

            let uuid = scim_entry.header.id;

            Ok((PersonEntryResponse {
                person_uuid: uuid,
                person_name: name,
                person_dname: display_name,
                can_delete: true,
            })
            .into_response())
        }

        Err(OperationError::AttributeUniqueness(attributes)) => {
            if attributes.contains(&Attribute::Name) {
                Ok((ErrorToastPartial {
                    err_code: OperationError::UI0005PersonAlreadyExists,
                    operation_id: kopid.eventid,
                })
                .into_response())
            } else if attributes.contains(&Attribute::Mail) {
                Ok((ErrorToastPartial {
                    err_code: OperationError::UI0007DuplicateEmail,
                    operation_id: kopid.eventid,
                })
                .into_response())
            } else {
                Err(HtmxError::new(
                    &kopid,
                    OperationError::AttributeUniqueness(attributes),
                    domain_info.clone(),
                )
                .into())
            }
        }
        Err(OperationError::SchemaViolation(schemaerror)) => {
            if let SchemaError::InvalidAttributeSyntax(ref details) = schemaerror {
                if details == "displayname" {
                    return Ok((ErrorToastPartial {
                        err_code: OperationError::UI0006MissingDisplayName,
                        operation_id: kopid.eventid,
                    })
                    .into_response());
                }
                if details == "name" {
                    return Ok((ErrorToastPartial {
                        err_code: OperationError::UI0008InvalidUserName,
                        operation_id: kopid.eventid,
                    })
                    .into_response());
                }
            }
            Err(HtmxError::new(
                &kopid,
                OperationError::SchemaViolation(schemaerror),
                domain_info.clone(),
            )
            .into())
        }
        Err(error) => Err(HtmxError::new(&kopid, error, domain_info.clone()).into()),
    }
}

// TODO: Is rehook_string_list_removers from server/core/static/external/forms.js relevant?
pub(crate) async fn remove_person(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    Path(person_id): Path<String>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let result = state
        .qe_w_ref
        .scim_entry_id_delete(
            client_auth_info.clone(),
            kopid.eventid,
            person_id,
            EntryClass::Person,
        )
        .await;
    Ok(match result {
        Ok(()) => (SavedToast {}).into_response(),
        Err(err) => error_toast(&kopid, &domain_info, err),
    })
}

pub(crate) async fn view_persons_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let persons = get_persons_info(state.clone(), &kopid, client_auth_info.clone()).await?;
    let viewer = Viewer::load(&state, &kopid, &client_auth_info).await;
    let persons_partial = PersonsPartialView {
        persons,
        can_rw: uat_can_rw(&client_auth_info),
        can_create: viewer.can_create(Section::Persons),
        sections: viewer.sections(),
    };
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl("/ui/admin/persons".to_string());
    Ok(if is_htmx {
        (push_url, persons_partial).into_response()
    } else {
        (
            push_url,
            PersonsView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial: persons_partial,
                title: "Persons".to_string(),
            },
        )
            .into_response()
    })
}

pub async fn get_person_info(
    uuid: Uuid,
    state: ServerState,
    kopid: &KOpId,
    client_auth_info: ClientAuthInfo,
) -> Result<(ScimPerson, ScimEffectiveAccess), WebError> {
    let scim_entry: ScimEntryKanidm = state
        .qe_r_ref
        .scim_entry_id_get(
            client_auth_info.clone(),
            kopid.eventid,
            uuid.to_string(),
            EntryClass::Person,
            ScimEntryGetQuery {
                attributes: Some(Vec::from(PERSON_ATTRIBUTES)),
                ext_access_check: true,
                ..Default::default()
            },
        )
        .await?;

    if let Some(personinfo_info) = scimentry_into_personinfo(scim_entry) {
        Ok(personinfo_info)
    } else {
        Err(WebError::from(OperationError::InvalidState))
    }
}

async fn get_persons_info(
    state: ServerState,
    kopid: &KOpId,
    client_auth_info: ClientAuthInfo,
) -> Result<Vec<(ScimPerson, ScimEffectiveAccess)>, WebError> {
    let filter = ScimFilter::Equal(Attribute::Class.into(), EntryClass::Person.into());

    let base: ScimListResponse = state
        .qe_r_ref
        .scim_entry_search(
            client_auth_info.clone(),
            kopid.eventid,
            filter,
            ScimEntryGetQuery {
                attributes: Some(Vec::from(PERSON_ATTRIBUTES)),
                ext_access_check: true,
                sort_by: Some(Attribute::Name),
                ..Default::default()
            },
        )
        .await?;

    let persons: Vec<_> = base
        .resources
        .into_iter()
        // TODO: Filtering away unsuccessful entries may not be desired.
        .filter_map(scimentry_into_personinfo)
        .collect();

    Ok(persons)
}

fn scimentry_into_personinfo(
    scim_entry: ScimEntryKanidm,
) -> Option<(ScimPerson, ScimEffectiveAccess)> {
    let scim_effective_access = scim_entry.ext_access_check.clone()?; // TODO: This should be an error msg.
    let person = ScimPerson::try_from(scim_entry).ok()?;

    Some((person, scim_effective_access))
}
