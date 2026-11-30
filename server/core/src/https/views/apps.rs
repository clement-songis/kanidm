#![allow(clippy::result_large_err)]

use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Path, Query, State},
    http::{header::CONTENT_TYPE, StatusCode},
    response::{IntoResponse, Response},
    Extension,
};
use axum_htmx::{HxPushUrl, HxTarget};
use serde::Deserialize;

use kanidm_proto::internal::{AppLink, UserAuthToken};
use kanidmd_lib::idm::application::LdapApplicationSummary;

use super::{constants::Urls, navbar::NavbarCtx};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    views::errors::HtmxError,
    ServerState,
};

#[derive(Template, WebTemplate)]
#[template(path = "apps.html")]
struct AppsView {
    navbar_ctx: NavbarCtx,
    apps_partial: AppsPartialView,
}

#[derive(Template, WebTemplate)]
#[template(path = "apps_partial.html")]
struct AppsPartialView {
    apps: Vec<AppLink>,
    ldap_apps: Vec<LdapApplicationSummary>,
    has_linked_apps: bool,
}

impl AppsPartialView {
    fn filtered(
        mut apps: Vec<AppLink>,
        mut ldap_apps: Vec<LdapApplicationSummary>,
        query: &str,
    ) -> Self {
        let has_linked_apps = !apps.is_empty() || !ldap_apps.is_empty();
        let query = query.trim().to_lowercase();
        if !query.is_empty() {
            apps.retain(|AppLink::Oauth2 { display_name, .. }| {
                display_name.to_lowercase().contains(&query)
            });
            ldap_apps.retain(|app| app.display_name.to_lowercase().contains(&query));
        }
        Self {
            apps,
            ldap_apps,
            has_linked_apps,
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct AppsQuery {
    #[serde(default)]
    q: String,
}

pub(crate) async fn view_apps_get(
    State(state): State<ServerState>,
    Query(query): Query<AppsQuery>,
    HxTarget(target): HxTarget,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    // Because this is the route where the login page can land, we need to actually alter
    // our response as a result. If the user comes here directly we need to render the full
    // page, otherwise we need to render the partial.
    let app_links = state
        .qe_r_ref
        .handle_list_applinks(client_auth_info.clone(), kopid.eventid)
        .await
        .map_err(|old| HtmxError::new(&kopid, old, domain_info.clone()))?;
    let ldap_apps = state
        .qe_r_ref
        .handle_list_ldap_applications(client_auth_info.clone(), kopid.eventid)
        .await
        .map_err(|old| HtmxError::new(&kopid, old, domain_info.clone()))?;
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let apps_partial = AppsPartialView::filtered(app_links, ldap_apps, &query.q);
    if target.as_deref() == Some("app-results") {
        return Ok(apps_partial.into_response());
    }

    Ok({
        let mut navbar_ctx = NavbarCtx::new(domain_info, &uat.ui_hints);
        navbar_ctx.app_search_query = apps_partial.has_linked_apps.then_some(query.q);
        let apps_view = AppsView {
            navbar_ctx,
            apps_partial,
        };
        (HxPushUrl(Urls::Apps.to_string()), apps_view).into_response()
    })
}

/// The image of an LDAP application the user may bind to.
pub(crate) async fn view_app_image_get(
    State(state): State<ServerState>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(name): Path<String>,
) -> Response {
    match state
        .qe_r_ref
        .handle_ldap_application_image_get(client_auth_info, &name)
        .await
    {
        Ok(Some(image)) => (
            StatusCode::OK,
            [(CONTENT_TYPE, image.filetype.as_content_type_str())],
            image.contents,
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "").into_response(),
        Err(err) => crate::https::errors::WebError::from(err).into_response(),
    }
}
