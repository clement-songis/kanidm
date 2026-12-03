#![allow(clippy::result_large_err)]

use super::{
    admin::{
        accounts::{auth_sessions, SessionView},
        common::{error_toast, fetch_entry, uat_can_rw},
    },
    constants::{ProfileMenuItems, Urls},
    errors::HtmxError,
    navbar::NavbarCtx,
};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Path, State},
    response::{IntoResponse, Response},
    Extension,
};
use axum_htmx::{HxReswap, HxRetarget, SwapOption};
use kanidm_proto::{
    attribute::Attribute,
    internal::{OperationError, UserAuthToken},
};
use kanidmd_lib::{constants::EntryClass, idm::authentication::ClientAuthInfo};
use uuid::Uuid;

#[derive(Template, WebTemplate)]
#[template(path = "user_settings.html")]
struct SessionsView {
    navbar_ctx: NavbarCtx,
    profile_partial: SessionsPartialView,
}

#[derive(Template, WebTemplate)]
#[template(path = "user_settings_sessions_partial.html")]
struct SessionsPartialView {
    menu_active_item: ProfileMenuItems,
    sessions: Vec<SessionView>,
    current_session: Uuid,
    can_rw: bool,
}

async fn sessions_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    uat: &UserAuthToken,
) -> Result<SessionsPartialView, OperationError> {
    let entry = fetch_entry(
        state,
        kopid,
        client_auth_info,
        uat.uuid.to_string(),
        EntryClass::Account,
        &[Attribute::UserAuthTokenSession],
    )
    .await?;
    let mut sessions: Vec<SessionView> = auth_sessions(&entry)
        .into_iter()
        .filter(|session| !session.revoked)
        .collect();
    sessions.sort_by(|left, right| right.issued_at.cmp(&left.issued_at));
    Ok(SessionsPartialView {
        menu_active_item: ProfileMenuItems::Sessions,
        sessions,
        current_session: uat.session_id,
        can_rw: uat_can_rw(client_auth_info),
    })
}

pub(crate) async fn view_sessions_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let profile_partial = sessions_partial(&state, &kopid, &client_auth_info, uat)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    Ok(SessionsView {
        navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
        profile_partial,
    }
    .into_response())
}

pub(crate) async fn view_session_destroy_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Path(session_id): Path<Uuid>,
) -> Response {
    let uat: &UserAuthToken = match client_auth_info.pre_validated_uat() {
        Ok(uat) => uat,
        Err(err) => return error_toast(&kopid, &domain_info, err),
    };
    let result = state
        .qe_w_ref
        .handle_account_user_auth_token_destroy(
            client_auth_info.clone(),
            uat.uuid.to_string(),
            session_id,
            kopid.eventid,
        )
        .await;
    let rendered = match result {
        Ok(()) => sessions_partial(&state, &kopid, &client_auth_info, uat).await,
        Err(err) => Err(err),
    };
    match rendered {
        Ok(partial) => (
            HxRetarget("main".to_string()),
            HxReswap(SwapOption::OuterHtml),
            partial,
        )
            .into_response(),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}
