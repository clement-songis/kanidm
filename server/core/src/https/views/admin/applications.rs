#![allow(clippy::result_large_err)]

use super::common::{
    entry_filter, error_toast, fetch_entry, rerender, save_fields, search_entries, toast_result,
    update_image, AdminEntry, AdminSections, AttrFormPartial, FieldKind, FieldSpec, SavedToast,
    Section, Viewer,
};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    views::{errors::HtmxError, navbar::NavbarCtx, Urls},
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Multipart, Path, State},
    response::{IntoResponse, Response},
    Extension,
};
use axum_extra::extract::Form;
use axum_htmx::{HxPushUrl, HxRequest};
use kanidm_proto::{
    attribute::Attribute,
    internal::{CreateRequest, OperationError, UserAuthToken},
    v1::Entry as ProtoEntry,
};
use kanidmd_lib::{constants::EntryClass, idm::authentication::ClientAuthInfo};
use serde::Deserialize;
use std::collections::BTreeMap;
use uuid::Uuid;

const APPLICATION_LIST_ATTRIBUTES: [Attribute; 4] = [
    Attribute::Uuid,
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::LinkedGroup,
];

const APPLICATION_DETAIL_FIELDS: [FieldSpec; 5] = [
    FieldSpec::new(Attribute::Name, "Name", FieldKind::Text, ""),
    FieldSpec::new(Attribute::DisplayName, "Display name", FieldKind::Text, ""),
    FieldSpec::new(Attribute::Description, "Description", FieldKind::Text, ""),
    FieldSpec::new(
        Attribute::LinkedGroup,
        "Linked group",
        FieldKind::Text,
        "Members of this group may create passwords for the application.",
    ),
    FieldSpec::new(
        Attribute::ApplicationUrl,
        "URL",
        FieldKind::Url,
        "Opened from the apps page.",
    ),
];

const APPLICATION_SAMBA_FIELDS: [FieldSpec; 2] = [
    FieldSpec::new(
        Attribute::SambaDomainSid,
        "Domain SID",
        FieldKind::Text,
        "As shown by `net getlocalsid`: S-1-5-21- followed by three numbers.",
    ),
    FieldSpec::new(
        Attribute::SambaDomainName,
        "Domain name",
        FieldKind::Text,
        "The NetBIOS name of the server for a standalone server. Empty both fields to stop serving Samba.",
    ),
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct ApplicationsView {
    navbar_ctx: NavbarCtx,
    partial: ApplicationsPartial,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_applications_partial.html")]
struct ApplicationsPartial {
    applications: Vec<AdminEntry>,
    can_create: bool,
    sections: AdminSections,
}

async fn applications_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
) -> Result<ApplicationsPartial, OperationError> {
    let viewer = Viewer::load(state, kopid, client_auth_info).await;
    Ok(ApplicationsPartial {
        applications: search_entries(
            state,
            kopid,
            client_auth_info,
            EntryClass::Application,
            &APPLICATION_LIST_ATTRIBUTES,
        )
        .await?,
        can_create: viewer.can_create(Section::Applications),
        sections: viewer.sections(),
    })
}

pub(crate) async fn view_applications_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let partial = applications_partial(&state, &kopid, &client_auth_info)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl("/ui/admin/applications".to_string());
    Ok(if is_htmx {
        (push_url, partial).into_response()
    } else {
        (
            push_url,
            ApplicationsView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial,
                title: "LDAP applications".to_string(),
            },
        )
            .into_response()
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct ApplicationView {
    navbar_ctx: NavbarCtx,
    partial: ApplicationPartial,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_application_view_partial.html")]
struct ApplicationPartial {
    entry: AdminEntry,
    details_form: AttrFormPartial,
    samba_form: AttrFormPartial,
    sections: AdminSections,
}

pub(crate) async fn view_application_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> axum::response::Result<Response> {
    let attrs: Vec<Attribute> = APPLICATION_DETAIL_FIELDS
        .iter()
        .chain(APPLICATION_SAMBA_FIELDS.iter())
        .map(|spec| spec.attr.clone())
        .chain([Attribute::Uuid, Attribute::Spn, Attribute::Image])
        .collect();
    let entry = fetch_entry(
        &state,
        &kopid,
        &client_auth_info,
        uuid.to_string(),
        EntryClass::Application,
        &attrs,
    )
    .await
    .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let viewer = Viewer::load(&state, &kopid, &client_auth_info).await;
    let entry = entry.unlockable(viewer.can_unlock(Section::Applications));
    let partial = ApplicationPartial {
        sections: viewer.sections(),
        details_form: entry.form(
            "application-details",
            format!("/ui/api/admin/application/{uuid}/attrs/details"),
            &APPLICATION_DETAIL_FIELDS,
        ),
        samba_form: entry.form(
            "application-samba",
            format!("/ui/api/admin/application/{uuid}/attrs/samba"),
            &APPLICATION_SAMBA_FIELDS,
        ),
        entry,
    };
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl(format!("/ui/admin/application/{uuid}/view"));
    Ok(if is_htmx {
        (push_url, partial).into_response()
    } else {
        let title = format!("LDAP application - {}", partial.entry.text(Attribute::Name));
        (
            push_url,
            ApplicationView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial,
                title,
            },
        )
            .into_response()
    })
}

#[derive(Deserialize)]
pub(crate) struct CreateApplicationForm {
    name: String,
    display_name: String,
    linked_group: String,
}

pub(crate) async fn create_application(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Form(form): Form<CreateApplicationForm>,
) -> Response {
    let entry = ProtoEntry {
        attrs: BTreeMap::from([
            (
                Attribute::Class.to_string(),
                vec![
                    EntryClass::Object.to_string(),
                    EntryClass::Account.to_string(),
                    EntryClass::ServiceAccount.to_string(),
                    EntryClass::Application.to_string(),
                ],
            ),
            (
                Attribute::Name.to_string(),
                vec![form.name.trim().to_string()],
            ),
            (
                Attribute::DisplayName.to_string(),
                vec![form.display_name.trim().to_string()],
            ),
            (
                Attribute::LinkedGroup.to_string(),
                vec![form.linked_group.trim().to_string()],
            ),
        ]),
    };
    let result = state
        .qe_w_ref
        .handle_create(
            client_auth_info.clone(),
            CreateRequest {
                entries: vec![entry],
            },
            kopid.eventid,
        )
        .await;
    let rendered = match result {
        Ok(()) => applications_partial(&state, &kopid, &client_auth_info).await,
        Err(err) => Err(err),
    };
    match rendered {
        Ok(partial) => rerender(partial),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

pub(crate) async fn remove_application(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> Response {
    let result = state
        .qe_w_ref
        .scim_entry_id_delete(
            client_auth_info,
            kopid.eventid,
            uuid.to_string(),
            EntryClass::Application,
        )
        .await;
    match result {
        Ok(()) => SavedToast {}.into_response(),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

/// Samba domain SIDs are S-1-5-21 followed by three 32-bit sub-authorities.
fn is_domain_sid(sid: &str) -> bool {
    sid.strip_prefix("S-1-5-21-").is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('-').collect();
        parts.len() == 3 && parts.iter().all(|part| part.parse::<u32>().is_ok())
    })
}

fn form_value<'a>(form: &'a [(String, String)], attr: &Attribute) -> &'a str {
    let name = attr.to_string();
    form.iter()
        .rev()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.trim())
        .unwrap_or_default()
}

pub(crate) async fn save_application_attrs(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((uuid, section)): Path<(Uuid, String)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let specs: &[FieldSpec] = match section.as_str() {
        "details" => &APPLICATION_DETAIL_FIELDS,
        "samba" => {
            let sid = form_value(&form, &Attribute::SambaDomainSid);
            let domain = form_value(&form, &Attribute::SambaDomainName);
            if sid.is_empty() != domain.is_empty() || !(sid.is_empty() || is_domain_sid(sid)) {
                return error_toast(
                    &kopid,
                    &domain_info,
                    OperationError::InvalidAttribute(
                        "Set both a valid domain SID and a domain name, or neither.".to_string(),
                    ),
                );
            }
            &APPLICATION_SAMBA_FIELDS
        }
        _ => return error_toast(&kopid, &domain_info, OperationError::InvalidRequestState),
    };
    let result = save_fields(
        &state,
        &kopid,
        &client_auth_info,
        uuid,
        EntryClass::Application,
        specs,
        &form,
    )
    .await;
    toast_result(&kopid, &domain_info, result)
}

pub(crate) async fn set_application_image(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    multipart: Multipart,
) -> Response {
    update_image(
        &state,
        &kopid,
        &domain_info,
        client_auth_info,
        entry_filter(uuid, EntryClass::Application),
        Some(multipart),
    )
    .await
}

pub(crate) async fn remove_application_image(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> Response {
    update_image(
        &state,
        &kopid,
        &domain_info,
        client_auth_info,
        entry_filter(uuid, EntryClass::Application),
        None,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::is_domain_sid;

    #[test]
    fn test_is_domain_sid() {
        assert!(is_domain_sid("S-1-5-21-1111111111-2222222222-3333333333"));
        assert!(!is_domain_sid("S-1-5-21-1-2"));
        assert!(!is_domain_sid("S-1-5-21-1-2-3-500"));
        assert!(!is_domain_sid("S-1-5-32-1-2-3"));
    }
}
