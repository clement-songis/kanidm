#![allow(clippy::result_large_err)]

use super::{
    constants::{ProfileMenuItems, Urls},
    navbar::NavbarCtx,
};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    views::{
        errors::HtmxError,
        login::ReauthPurpose,
        reauth::{render_readonly, render_reauth, uat_privilege_decision, PrivilegeDecision},
    },
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Extension,
};
use axum_extra::extract::{CookieJar, Form};
use kanidm_proto::{
    internal::{OperationError, UserAuthToken},
    scim_v1::ScimApplicationPasswordCreate,
};
use kanidmd_lib::{
    idm::{application::LdapApplicationSummary, server::DomainInfoRead},
    prelude::{ClientAuthInfo, Uuid},
};
use serde::Deserialize;

#[derive(Template, WebTemplate)]
#[template(path = "user_settings.html")]
pub(crate) struct AppPasswordsView {
    navbar_ctx: NavbarCtx,
    profile_partial: AppPasswordsPartialView,
}

/// Shown once, right after a secret was generated: it cannot be retrieved later.
pub(crate) struct NewSecret {
    application: String,
    label: String,
    secret: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "app_passwords_partial.html")]
pub(crate) struct AppPasswordsPartialView {
    menu_active_item: ProfileMenuItems,
    spn: String,
    apps: Vec<LdapApplicationSummary>,
    new_secret: Option<NewSecret>,
    error: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct CreateForm {
    application_uuid: Uuid,
    label: String,
    /// Checkbox: present only when ticked.
    #[serde(default)]
    store_nt_hash: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct RenameForm {
    uuid: Uuid,
    label: String,
}

#[derive(Deserialize)]
pub(crate) struct PasswordForm {
    uuid: Uuid,
}

async fn list_apps(
    state: &ServerState,
    client_auth_info: ClientAuthInfo,
    kopid: &KOpId,
) -> Result<Vec<LdapApplicationSummary>, OperationError> {
    state
        .qe_r_ref
        .handle_list_ldap_applications(client_auth_info, kopid.eventid)
        .await
}

/// Errors the user can fix are shown inline; anything else uses the generic handling.
fn user_facing_error(err: &OperationError) -> Option<String> {
    match err {
        OperationError::EmptyRequest => Some("The label cannot be empty.".to_string()),
        OperationError::InvalidAttribute(msg) => Some(format!("Invalid label: {msg}.")),
        OperationError::NoMatchingEntries => {
            Some("This password no longer exists. It may have been deleted meanwhile.".to_string())
        }
        _ => None,
    }
}

async fn render_partial(
    state: &ServerState,
    client_auth_info: ClientAuthInfo,
    kopid: &KOpId,
    domain_info: DomainInfoRead,
    new_secret: Option<NewSecret>,
    error: Option<String>,
) -> axum::response::Result<Response> {
    let spn = client_auth_info
        .pre_validated_uat()
        .map(|uat| uat.spn.clone())
        .map_err(|op_err| HtmxError::new(kopid, op_err, domain_info.clone()))?;
    let apps = list_apps(state, client_auth_info, kopid)
        .await
        .map_err(|op_err| HtmxError::new(kopid, op_err, domain_info))?;

    Ok(AppPasswordsPartialView {
        menu_active_item: ProfileMenuItems::AppPasswords,
        spn,
        apps,
        new_secret,
        error,
    }
    .into_response())
}

pub(crate) async fn view_app_passwords_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
) -> axum::response::Result<Response> {
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    match uat_privilege_decision(uat) {
        PrivilegeDecision::Proceed => {}
        PrivilegeDecision::ReauthRequired => {
            return render_reauth(
                state,
                jar,
                domain_info,
                client_auth_info,
                kopid,
                ReauthPurpose::ProfileSettings,
                Urls::AppPasswords,
            )
            .await
        }
        PrivilegeDecision::ReadOnly => return render_readonly(domain_info, uat, kopid).await,
    };

    let apps = list_apps(&state, client_auth_info.clone(), &kopid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    Ok(AppPasswordsView {
        navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
        profile_partial: AppPasswordsPartialView {
            menu_active_item: ProfileMenuItems::AppPasswords,
            spn: uat.spn.clone(),
            apps,
            new_secret: None,
            error: None,
        },
    }
    .into_response())
}

pub(crate) async fn view_app_password_create_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Form(form): Form<CreateForm>,
) -> axum::response::Result<Response> {
    let label = form.label.trim().to_string();
    if label.is_empty() {
        return render_partial(
            &state,
            client_auth_info,
            &kopid,
            domain_info,
            None,
            user_facing_error(&OperationError::EmptyRequest),
        )
        .await;
    }

    // The backend accepts any application uuid, so restrict creation to the
    // applications this user may actually bind to.
    let apps = list_apps(&state, client_auth_info.clone(), &kopid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let Some(app) = apps.iter().find(|app| app.uuid == form.application_uuid) else {
        return Err(HtmxError::new(&kopid, OperationError::AccessDenied, domain_info).into());
    };
    if app.passwords.iter().any(|pwd| pwd.label == label) {
        return render_partial(
            &state,
            client_auth_info,
            &kopid,
            domain_info,
            None,
            Some(format!(
                "A password named \"{label}\" already exists for {}. Regenerate it instead, or choose another name.",
                app.display_name
            )),
        )
        .await;
    }
    let store_nt_hash = form.store_nt_hash.is_some();
    if store_nt_hash && !app.samba {
        return Err(HtmxError::new(&kopid, OperationError::AccessDenied, domain_info).into());
    }
    if store_nt_hash && app.has_nt_hash() {
        return render_partial(
            &state,
            client_auth_info,
            &kopid,
            domain_info,
            None,
            Some(format!(
                "You already have a Samba compatible password for {}. Delete it first: Samba can only use one.",
                app.display_name
            )),
        )
        .await;
    }
    let application = app.display_name.clone();

    let uat_uuid = client_auth_info
        .pre_validated_uat()
        .map(|uat| uat.uuid)
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let created = state
        .qe_w_ref
        .scim_person_application_create_password(
            client_auth_info.clone(),
            kopid.eventid,
            uat_uuid.to_string(),
            ScimApplicationPasswordCreate {
                application_uuid: form.application_uuid,
                label,
                store_nt_hash,
            },
        )
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    render_partial(
        &state,
        client_auth_info,
        &kopid,
        domain_info,
        Some(NewSecret {
            application,
            label: created.label,
            secret: created.secret,
        }),
        None,
    )
    .await
}

pub(crate) async fn view_app_password_rename_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Form(form): Form<RenameForm>,
) -> axum::response::Result<Response> {
    let result = state
        .qe_w_ref
        .handle_self_application_password_rename(
            client_auth_info.clone(),
            kopid.eventid,
            form.uuid,
            form.label,
        )
        .await;

    let error = match result {
        Ok(()) => None,
        Err(err) => match user_facing_error(&err) {
            Some(msg) => Some(msg),
            None => return Err(HtmxError::new(&kopid, err, domain_info).into()),
        },
    };

    render_partial(&state, client_auth_info, &kopid, domain_info, None, error).await
}

pub(crate) async fn view_app_password_regenerate_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Form(form): Form<PasswordForm>,
) -> axum::response::Result<Response> {
    let apps = list_apps(&state, client_auth_info.clone(), &kopid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let found = apps.iter().find_map(|app| {
        app.passwords
            .iter()
            .find(|pwd| pwd.uuid == form.uuid)
            .map(|pwd| (app.display_name.clone(), pwd.label.clone()))
    });
    let Some((application, label)) = found else {
        return render_partial(
            &state,
            client_auth_info,
            &kopid,
            domain_info,
            None,
            user_facing_error(&OperationError::NoMatchingEntries),
        )
        .await;
    };

    let secret = state
        .qe_w_ref
        .handle_self_application_password_regenerate(
            client_auth_info.clone(),
            kopid.eventid,
            form.uuid,
        )
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    render_partial(
        &state,
        client_auth_info,
        &kopid,
        domain_info,
        Some(NewSecret {
            application,
            label,
            secret,
        }),
        None,
    )
    .await
}

pub(crate) async fn view_app_password_delete_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Form(form): Form<PasswordForm>,
) -> axum::response::Result<Response> {
    let uat_uuid = client_auth_info
        .pre_validated_uat()
        .map(|uat| uat.uuid)
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    state
        .qe_w_ref
        .scim_person_application_delete_password(
            client_auth_info.clone(),
            kopid.eventid,
            uat_uuid.to_string(),
            form.uuid,
        )
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    render_partial(&state, client_auth_info, &kopid, domain_info, None, None).await
}
