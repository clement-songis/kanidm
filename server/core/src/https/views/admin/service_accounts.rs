#![allow(clippy::result_large_err)]

use super::{
    accounts::{
        api_tokens, AccountKind, AccountSections, SessionView, ACCOUNT_SECTION_ATTRIBUTES,
        POSIX_FIELDS, VALIDITY_FIELDS,
    },
    common::{
        error_toast, fetch_entry, rerender, save_fields, search_entries, toast_result, AdminEntry,
        AdminSections, AttrFormPartial, FieldKind, FieldSpec, SavedToast, Section, Viewer,
    },
};
use crate::https::{
    extractors::{DomainInfo, DomainInfoRead, VerifiedClientInformation},
    middleware::KOpId,
    views::{errors::HtmxError, navbar::NavbarCtx, Urls},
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
    internal::{CreateRequest, OperationError, UserAuthToken},
    v1::Entry as ProtoEntry,
};
use kanidmd_lib::{constants::EntryClass, idm::authentication::ClientAuthInfo};
use serde::Deserialize;
use std::collections::BTreeMap;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

const SERVICE_ACCOUNT_LIST_ATTRIBUTES: [Attribute; 4] = [
    Attribute::Uuid,
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::EntryManagedBy,
];

const SERVICE_ACCOUNT_VIEW_ATTRIBUTES: [Attribute; 9] = [
    Attribute::Uuid,
    Attribute::Name,
    Attribute::Spn,
    Attribute::DisplayName,
    Attribute::Description,
    Attribute::Mail,
    Attribute::EntryManagedBy,
    Attribute::AccountValidFrom,
    Attribute::AccountExpire,
];

const SERVICE_ACCOUNT_DETAIL_FIELDS: [FieldSpec; 5] = [
    FieldSpec::new(Attribute::Name, "Name", FieldKind::Text, ""),
    FieldSpec::new(Attribute::DisplayName, "Display name", FieldKind::Text, ""),
    FieldSpec::new(Attribute::Description, "Description", FieldKind::Text, ""),
    FieldSpec::new(
        Attribute::Mail,
        "Email addresses",
        FieldKind::Multi,
        "One per line; the first one is the primary address.",
    ),
    FieldSpec::new(
        Attribute::EntryManagedBy,
        "Managed by",
        FieldKind::Text,
        "Name of the group or account allowed to manage this service account.",
    ),
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct ServiceAccountsView {
    navbar_ctx: NavbarCtx,
    partial: ServiceAccountsPartial,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_service_accounts_partial.html")]
struct ServiceAccountsPartial {
    accounts: Vec<AdminEntry>,
    can_create: bool,
    sections: AdminSections,
}

async fn service_accounts_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
) -> Result<ServiceAccountsPartial, OperationError> {
    let viewer = Viewer::load(state, kopid, client_auth_info).await;
    let accounts = search_entries(
        state,
        kopid,
        client_auth_info,
        EntryClass::ServiceAccount,
        &SERVICE_ACCOUNT_LIST_ATTRIBUTES,
    )
    .await?
    .into_iter()
    // LDAP applications are service accounts with their own page.
    .filter(|entry| !entry.has_class(EntryClass::Application))
    .collect();
    Ok(ServiceAccountsPartial {
        accounts,
        can_create: viewer.can_create(Section::ServiceAccounts),
        sections: viewer.sections(),
    })
}

pub(crate) async fn view_service_accounts_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let partial = service_accounts_partial(&state, &kopid, &client_auth_info)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl("/ui/admin/service_accounts".to_string());
    Ok(if is_htmx {
        (push_url, partial).into_response()
    } else {
        (
            push_url,
            ServiceAccountsView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial,
                title: "Service accounts".to_string(),
            },
        )
            .into_response()
    })
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct ServiceAccountView {
    navbar_ctx: NavbarCtx,
    partial: ServiceAccountPartial,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_service_account_view_partial.html")]
pub(crate) struct ServiceAccountPartial {
    entry: AdminEntry,
    details_form: AttrFormPartial,
    validity_form: AttrFormPartial,
    account: AccountSections,
    api_tokens: Vec<SessionView>,
    new_api_token: Option<String>,
    sections: AdminSections,
}

pub(crate) async fn service_account_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    uuid: Uuid,
) -> Result<ServiceAccountPartial, OperationError> {
    let attrs: Vec<Attribute> = SERVICE_ACCOUNT_VIEW_ATTRIBUTES
        .into_iter()
        .chain(ACCOUNT_SECTION_ATTRIBUTES)
        .collect();
    let entry = fetch_entry(
        state,
        kopid,
        client_auth_info,
        uuid.to_string(),
        EntryClass::ServiceAccount,
        &attrs,
    )
    .await?;
    let viewer = Viewer::load(state, kopid, client_auth_info).await;
    let entry = entry.unlockable(viewer.can_unlock(Section::ServiceAccounts));
    Ok(ServiceAccountPartial {
        sections: viewer.sections(),
        details_form: entry.form(
            "service-account-details",
            format!("/ui/api/admin/service_account/{uuid}/attrs/details"),
            &SERVICE_ACCOUNT_DETAIL_FIELDS,
        ),
        validity_form: entry.form(
            "service-account-validity",
            format!("/ui/api/admin/service_account/{uuid}/attrs/validity"),
            &VALIDITY_FIELDS,
        ),
        account: AccountSections::new(AccountKind::ServiceAccount, &entry),
        api_tokens: api_tokens(&entry),
        new_api_token: None,
        entry,
    })
}

pub(crate) async fn view_service_account_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> axum::response::Result<Response> {
    let partial = service_account_partial(&state, &kopid, &client_auth_info, uuid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl(format!("/ui/admin/service_account/{uuid}/view"));
    Ok(if is_htmx {
        (push_url, partial).into_response()
    } else {
        let title = format!("Service account - {}", partial.entry.text(Attribute::Name));
        (
            push_url,
            ServiceAccountView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial,
                title,
            },
        )
            .into_response()
    })
}

#[derive(Deserialize)]
pub(crate) struct CreateServiceAccountForm {
    name: String,
    display_name: String,
    managed_by: String,
}

pub(crate) async fn create_service_account(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Form(form): Form<CreateServiceAccountForm>,
) -> Response {
    let entry = ProtoEntry {
        attrs: BTreeMap::from([
            (
                Attribute::Class.to_string(),
                vec![
                    EntryClass::Object.to_string(),
                    EntryClass::Account.to_string(),
                    EntryClass::ServiceAccount.to_string(),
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
                Attribute::EntryManagedBy.to_string(),
                vec![form.managed_by.trim().to_string()],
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
        Ok(()) => service_accounts_partial(&state, &kopid, &client_auth_info).await,
        Err(err) => Err(err),
    };
    match rendered {
        Ok(partial) => rerender(partial),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

pub(crate) async fn remove_service_account(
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
            EntryClass::ServiceAccount,
        )
        .await;
    match result {
        Ok(()) => SavedToast {}.into_response(),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

pub(crate) async fn save_service_account_attrs(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((uuid, section)): Path<(Uuid, String)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (class, specs): (EntryClass, &[FieldSpec]) = match section.as_str() {
        "details" => (EntryClass::ServiceAccount, &SERVICE_ACCOUNT_DETAIL_FIELDS),
        "validity" => (EntryClass::ServiceAccount, &VALIDITY_FIELDS),
        "posix" => (EntryClass::ServiceAccount, &POSIX_FIELDS),
        _ => return error_toast(&kopid, &domain_info, OperationError::InvalidRequestState),
    };
    let result = save_fields(&state, &kopid, &client_auth_info, uuid, class, specs, &form).await;
    toast_result(&kopid, &domain_info, result)
}

#[derive(Deserialize)]
pub(crate) struct ApiTokenForm {
    label: String,
    expiry: Option<String>,
    read_write: Option<String>,
}

async fn render_with_token(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    domain_info: &DomainInfoRead,
    uuid: Uuid,
    result: Result<Option<String>, OperationError>,
) -> Response {
    let new_api_token = match result {
        Ok(new_api_token) => new_api_token,
        Err(err) => return error_toast(kopid, domain_info, err),
    };
    match service_account_partial(state, kopid, client_auth_info, uuid).await {
        Ok(partial) => rerender(ServiceAccountPartial {
            new_api_token,
            ..partial
        }),
        Err(err) => match new_api_token {
            // The token exists by now and can not be read again: show it on its own.
            Some(token) => rerender(NewApiTokenPartial { token }),
            None => error_toast(kopid, domain_info, err),
        },
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_new_api_token_partial.html")]
struct NewApiTokenPartial {
    token: String,
}

pub(crate) async fn generate_api_token(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ApiTokenForm>,
) -> Response {
    let expiry = match form
        .expiry
        .as_deref()
        .map(str::trim)
        .filter(|expiry| !expiry.is_empty())
        .map(|expiry| time::OffsetDateTime::parse(expiry, &Rfc3339))
        .transpose()
    {
        Ok(expiry) => expiry,
        Err(_) => {
            return error_toast(
                &kopid,
                &domain_info,
                OperationError::InvalidAttribute("expiry".to_string()),
            )
        }
    };
    let result = state
        .qe_w_ref
        .handle_service_account_api_token_generate(
            client_auth_info.clone(),
            uuid.to_string(),
            form.label.trim().to_string(),
            expiry,
            form.read_write.is_some(),
            false,
            kopid.eventid,
        )
        .await
        .map(Some);
    render_with_token(
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
        result,
    )
    .await
}

pub(crate) async fn destroy_api_token(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((uuid, token_id)): Path<(Uuid, Uuid)>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_service_account_api_token_destroy(
            client_auth_info.clone(),
            uuid.to_string(),
            token_id,
            kopid.eventid,
        )
        .await
        .map(|()| None);
    render_with_token(
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
        result,
    )
    .await
}
