#![allow(clippy::result_large_err)]

use super::{
    admin::common::{
        fetch_entry, save_fields, toast_result, AttrFormPartial, FieldKind, FieldSpec,
    },
    constants::{ProfileMenuItems, Urls},
    errors::HtmxError,
    navbar::NavbarCtx,
    reauth::{uat_privileges_active, uat_privileges_possible},
};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Extension,
};
use axum_extra::extract::Form;
use kanidm_proto::{attribute::Attribute, internal::UserAuthToken};
use kanidmd_lib::constants::EntryClass;

const SELF_POSIX_FIELDS: [FieldSpec; 1] = [FieldSpec::new(
    Attribute::LoginShell,
    "Login shell",
    FieldKind::Text,
    "Full path of the shell, such as /bin/bash. Systems fall back to their default shell when it is not installed.",
)];

#[derive(Template, WebTemplate)]
#[template(path = "user_settings.html")]
struct PosixView {
    navbar_ctx: NavbarCtx,
    profile_partial: PosixPartialView,
}

#[derive(Template, WebTemplate)]
#[template(path = "user_settings_posix_partial.html")]
struct PosixPartialView {
    menu_active_item: ProfileMenuItems,
    is_posix: bool,
    gidnumber: String,
    posix_form: AttrFormPartial,
}

pub(crate) async fn view_posix_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let entry = fetch_entry(
        &state,
        &kopid,
        &client_auth_info,
        uat.uuid.to_string(),
        EntryClass::Account,
        &[Attribute::GidNumber, Attribute::LoginShell],
    )
    .await
    .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let entry = entry.unlockable(!uat_privileges_active(uat) && uat_privileges_possible(uat));
    Ok(PosixView {
        navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
        profile_partial: PosixPartialView {
            menu_active_item: ProfileMenuItems::Posix,
            is_posix: entry.has_class(EntryClass::PosixAccount),
            gidnumber: entry.text(Attribute::GidNumber),
            posix_form: entry.form(
                "self-posix",
                "/ui/api/user_settings/edit_posix".to_string(),
                &SELF_POSIX_FIELDS,
            ),
        },
    }
    .into_response())
}

pub(crate) async fn view_posix_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let result = match client_auth_info.pre_validated_uat() {
        Ok(uat) => {
            save_fields(
                &state,
                &kopid,
                &client_auth_info,
                uat.uuid,
                EntryClass::PosixAccount,
                &SELF_POSIX_FIELDS,
                &form,
            )
            .await
        }
        Err(err) => Err(err),
    };
    toast_result(&kopid, &domain_info, result)
}
