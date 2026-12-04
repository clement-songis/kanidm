#![allow(clippy::result_large_err)]

use super::common::{
    entry_filter, error_toast, fetch_entry, rerender, save_fields, search_entries, toast_result,
    update_image, AdminEntry, AdminSections, AttrFormPartial, FieldKind, FieldSpec, SavedToast,
    Section, Viewer,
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
    extract::{Multipart, Path, State},
    response::{IntoResponse, Response},
    Extension,
};
use axum_extra::extract::Form;
use axum_htmx::{HxPushUrl, HxRequest};
use kanidm_proto::{
    attribute::Attribute,
    internal::{CreateRequest, Oauth2ClaimMapJoin, OperationError, UserAuthToken},
    scim_v1::{server::ScimValueKanidm, ScimOauth2ClaimMapJoinChar},
    v1::Entry as ProtoEntry,
};
use kanidmd_lib::{constants::EntryClass, idm::authentication::ClientAuthInfo};
use serde::Deserialize;
use std::collections::BTreeMap;
use uuid::Uuid;

const OAUTH2_LIST_ATTRIBUTES: [Attribute; 4] = [
    Attribute::Uuid,
    Attribute::Name,
    Attribute::DisplayName,
    Attribute::OAuth2RsOriginLanding,
];

const OAUTH2_DETAIL_FIELDS: [FieldSpec; 4] = [
    FieldSpec::new(Attribute::Name, "Client ID", FieldKind::Text, ""),
    FieldSpec::new(Attribute::DisplayName, "Display name", FieldKind::Text, ""),
    FieldSpec::new(
        Attribute::OAuth2RsOriginLanding,
        "Landing URL",
        FieldKind::Url,
        "Where the apps page sends users.",
    ),
    FieldSpec::new(
        Attribute::OAuth2RsOrigin,
        "Redirect URLs",
        FieldKind::Multi,
        "URLs the client may redirect to after authorisation, one per line.",
    ),
];

const OAUTH2_OPTION_FIELDS: [FieldSpec; 7] = [
    FieldSpec::new(
        Attribute::OAuth2StrictRedirectUri,
        "Strict redirect URLs",
        FieldKind::Bool,
        "Redirect URLs must match exactly instead of by origin.",
    ),
    FieldSpec::new(
        Attribute::OAuth2AllowInsecureClientDisablePkce,
        "Allow clients without PKCE",
        FieldKind::Bool,
        "Only for clients that can not use PKCE: it weakens the authorisation flow.",
    ),
    FieldSpec::new(
        Attribute::OAuth2JwtLegacyCryptoEnable,
        "Legacy token signing",
        FieldKind::Bool,
        "Sign ID tokens with RS256 for clients that do not support ES256.",
    ),
    FieldSpec::new(
        Attribute::OAuth2AllowLocalhostRedirect,
        "Allow localhost redirects",
        FieldKind::Bool,
        "Lets native apps redirect to a loopback address.",
    ),
    FieldSpec::new(
        Attribute::OAuth2PreferShortUsername,
        "Prefer short username",
        FieldKind::Bool,
        "Send the name instead of the SPN as preferred_username.",
    ),
    FieldSpec::new(
        Attribute::OAuth2DeviceFlowEnable,
        "Device flow",
        FieldKind::Bool,
        "Lets devices without a browser sign in with a code.",
    ),
    FieldSpec::new(
        Attribute::OAuth2ConsentPromptEnable,
        "Consent prompt",
        FieldKind::Bool,
        "Ask users to consent to the scopes the client requests.",
    ),
];

const OAUTH2_VIEW_ATTRIBUTES: [Attribute; 6] = [
    Attribute::Uuid,
    Attribute::OAuth2RsScopeMap,
    Attribute::OAuth2RsSupScopeMap,
    Attribute::OAuth2RsClaimMap,
    Attribute::OAuth2RsBasicSecret,
    Attribute::Image,
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_oauth2_view_partial.html")]
struct OauthViewPartial {
    resources: Vec<AdminEntry>,
    can_create: bool,
    sections: AdminSections,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct OAuthView {
    navbar_ctx: NavbarCtx,
    partial: OauthViewPartial,
    title: String,
}

async fn oauth2_list_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
) -> Result<OauthViewPartial, OperationError> {
    let viewer = Viewer::load(state, kopid, client_auth_info).await;
    Ok(OauthViewPartial {
        resources: search_entries(
            state,
            kopid,
            client_auth_info,
            EntryClass::OAuth2ResourceServer,
            &OAUTH2_LIST_ATTRIBUTES,
        )
        .await?,
        can_create: viewer.can_create(Section::Oauth2),
        sections: viewer.sections(),
    })
}

pub async fn view_oauth2_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let oauth2s = oauth2_list_partial(&state, &kopid, &client_auth_info)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let push_url = HxPushUrl("/ui/admin/oauth2".to_string());
    Ok(if is_htmx {
        (push_url, oauth2s).into_response()
    } else {
        (
            push_url,
            OAuthView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial: oauth2s,
                title: "OAuth2".to_string(),
            },
        )
            .into_response()
    })
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ClientType {
    Basic,
    Public,
}

#[derive(Deserialize)]
pub(crate) struct CreateOauth2Form {
    name: String,
    display_name: String,
    landing: String,
    client_type: ClientType,
}

pub(crate) async fn create_oauth2(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Form(form): Form<CreateOauth2Form>,
) -> Response {
    let type_class = match form.client_type {
        ClientType::Basic => EntryClass::OAuth2ResourceServerBasic,
        ClientType::Public => EntryClass::OAuth2ResourceServerPublic,
    };
    let entry = ProtoEntry {
        attrs: BTreeMap::from([
            (
                Attribute::Class.to_string(),
                vec![
                    EntryClass::Object.to_string(),
                    EntryClass::Account.to_string(),
                    EntryClass::OAuth2ResourceServer.to_string(),
                    type_class.to_string(),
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
                Attribute::OAuth2RsOriginLanding.to_string(),
                vec![form.landing.trim().to_string()],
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
        Ok(()) => oauth2_list_partial(&state, &kopid, &client_auth_info).await,
        Err(err) => Err(err),
    };
    match rendered {
        Ok(partial) => rerender(partial),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

pub(crate) async fn remove_oauth2(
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
            EntryClass::OAuth2ResourceServer,
        )
        .await;
    match result {
        Ok(()) => SavedToast {}.into_response(),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

pub(crate) struct ScopeMapView {
    group: String,
    group_uuid: Uuid,
    scopes: String,
}

pub(crate) struct ClaimMapView {
    claim: String,
    group: String,
    group_uuid: Uuid,
    values: String,
    join: &'static str,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct Oauth2ClientView {
    navbar_ctx: NavbarCtx,
    partial: Oauth2ClientPartial,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_oauth2_client_partial.html")]
struct Oauth2ClientPartial {
    entry: AdminEntry,
    is_basic: bool,
    details_form: AttrFormPartial,
    options_form: AttrFormPartial,
    scope_maps: Vec<ScopeMapView>,
    sup_scope_maps: Vec<ScopeMapView>,
    claim_maps: Vec<ClaimMapView>,
    sections: AdminSections,
}

fn scope_maps(entry: &AdminEntry, attr: Attribute) -> Vec<ScopeMapView> {
    match entry.attrs.get(&attr) {
        Some(ScimValueKanidm::OAuth2ScopeMap(maps)) => maps
            .iter()
            .map(|map| ScopeMapView {
                group: map.group.clone(),
                group_uuid: map.group_uuid,
                scopes: map.scopes.iter().cloned().collect::<Vec<_>>().join(" "),
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn claim_maps(entry: &AdminEntry) -> Vec<ClaimMapView> {
    match entry.attrs.get(&Attribute::OAuth2RsClaimMap) {
        Some(ScimValueKanidm::OAuth2ClaimMap(maps)) => maps
            .iter()
            .map(|map| ClaimMapView {
                claim: map.claim.clone(),
                group: map.group.clone(),
                group_uuid: map.group_uuid,
                values: map.values.iter().cloned().collect::<Vec<_>>().join(" "),
                join: match map.join_char {
                    ScimOauth2ClaimMapJoinChar::CommaSeparatedValue => "csv",
                    ScimOauth2ClaimMapJoinChar::SpaceSeparatedValue => "ssv",
                    ScimOauth2ClaimMapJoinChar::JsonArray => "array",
                },
            })
            .collect(),
        _ => Vec::new(),
    }
}

async fn oauth2_client_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    uuid: Uuid,
) -> Result<Oauth2ClientPartial, OperationError> {
    let attrs: Vec<Attribute> = OAUTH2_DETAIL_FIELDS
        .iter()
        .chain(OAUTH2_OPTION_FIELDS.iter())
        .map(|spec| spec.attr.clone())
        .chain(OAUTH2_VIEW_ATTRIBUTES)
        .collect();
    let entry = fetch_entry(
        state,
        kopid,
        client_auth_info,
        uuid.to_string(),
        EntryClass::OAuth2ResourceServer,
        &attrs,
    )
    .await?;
    let viewer = Viewer::load(state, kopid, client_auth_info).await;
    let entry = entry.unlockable(viewer.can_unlock(Section::Oauth2));
    let is_basic = entry.has_class(EntryClass::OAuth2ResourceServerBasic);
    // The schema allows each of these options on one client type only.
    let option_fields: Vec<FieldSpec> = OAUTH2_OPTION_FIELDS
        .iter()
        .filter(|spec| match spec.attr {
            Attribute::OAuth2AllowInsecureClientDisablePkce => is_basic,
            Attribute::OAuth2AllowLocalhostRedirect => !is_basic,
            _ => true,
        })
        .cloned()
        .collect();
    Ok(Oauth2ClientPartial {
        sections: viewer.sections(),
        is_basic,
        details_form: entry.form(
            "oauth2-details",
            format!("/ui/api/admin/oauth2/{uuid}/attrs/details"),
            &OAUTH2_DETAIL_FIELDS,
        ),
        options_form: entry.form(
            "oauth2-options",
            format!("/ui/api/admin/oauth2/{uuid}/attrs/options"),
            &option_fields,
        ),
        scope_maps: scope_maps(&entry, Attribute::OAuth2RsScopeMap),
        sup_scope_maps: scope_maps(&entry, Attribute::OAuth2RsSupScopeMap),
        claim_maps: claim_maps(&entry),
        entry,
    })
}

pub(crate) async fn view_oauth2_client_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> axum::response::Result<Response> {
    let partial = oauth2_client_partial(&state, &kopid, &client_auth_info, uuid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl(format!("/ui/admin/oauth2/{uuid}/view"));
    Ok(if is_htmx {
        (push_url, partial).into_response()
    } else {
        let title = format!("OAuth2 - {}", partial.entry.text(Attribute::Name));
        (
            push_url,
            Oauth2ClientView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial,
                title,
            },
        )
            .into_response()
    })
}

async fn then_render_client(
    result: Result<(), OperationError>,
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    domain_info: &DomainInfoRead,
    uuid: Uuid,
) -> Response {
    let rendered = match result {
        Ok(()) => oauth2_client_partial(state, kopid, client_auth_info, uuid).await,
        Err(err) => Err(err),
    };
    match rendered {
        Ok(partial) => rerender(partial),
        Err(err) => error_toast(kopid, domain_info, err),
    }
}

fn client_filter(uuid: Uuid) -> kanidmd_lib::filter::Filter<kanidmd_lib::filter::FilterInvalid> {
    entry_filter(uuid, EntryClass::OAuth2ResourceServer)
}

pub(crate) async fn save_oauth2_attrs(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((uuid, section)): Path<(Uuid, String)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let specs: &[FieldSpec] = match section.as_str() {
        "details" => &OAUTH2_DETAIL_FIELDS,
        "options" => &OAUTH2_OPTION_FIELDS,
        _ => return error_toast(&kopid, &domain_info, OperationError::InvalidRequestState),
    };
    let result = save_fields(
        &state,
        &kopid,
        &client_auth_info,
        uuid,
        EntryClass::OAuth2ResourceServer,
        specs,
        &form,
    )
    .await;
    toast_result(&kopid, &domain_info, result)
}

pub(crate) async fn set_oauth2_image(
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
        client_filter(uuid),
        Some(multipart),
    )
    .await
}

pub(crate) async fn remove_oauth2_image(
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
        client_filter(uuid),
        None,
    )
    .await
}

#[derive(Template, WebTemplate)]
#[template(
    ext = "html",
    source = "<div class=\"secret-box\"><code id=\"basic-secret-value\" class=\"break\">(( secret ))</code>\
<button type=\"button\" class=\"btn btn-sm\" data-copy-target=\"basic-secret-value\"><span data-copy-label>Copy</span></button></div>"
)]
struct BasicSecretPartial {
    secret: String,
}

pub(crate) async fn show_basic_secret(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> Response {
    let result = state
        .qe_r_ref
        .handle_oauth2_basic_secret_read(
            client_auth_info,
            entry_filter(uuid, EntryClass::OAuth2ResourceServerBasic),
            kopid.eventid,
        )
        .await;
    match result {
        Ok(Some(secret)) => BasicSecretPartial { secret }.into_response(),
        Ok(None) => error_toast(&kopid, &domain_info, OperationError::NoMatchingEntries),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

/// Purging the secret makes the server generate a new one, as `kanidm system oauth2
/// reset-secrets` does.
pub(crate) async fn reset_basic_secret(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_internalpatch(
            client_auth_info,
            entry_filter(uuid, EntryClass::OAuth2ResourceServerBasic),
            ProtoEntry {
                attrs: BTreeMap::from([(Attribute::OAuth2RsBasicSecret.to_string(), Vec::new())]),
            },
            kopid.eventid,
        )
        .await;
    toast_result(&kopid, &domain_info, result)
}

fn split_values(values: &str) -> Vec<String> {
    values
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

#[derive(Deserialize)]
pub(crate) struct ScopeMapForm {
    group: String,
    scopes: String,
}

#[derive(Deserialize)]
pub(crate) struct ScopeMapDeleteForm {
    group: String,
}

pub(crate) async fn update_scope_map(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((uuid, kind)): Path<(Uuid, String)>,
    Form(form): Form<ScopeMapForm>,
) -> Response {
    let group = form.group.trim().to_string();
    let scopes = split_values(&form.scopes);
    let filter = client_filter(uuid);
    let result = match kind.as_str() {
        "scope_map" => {
            state
                .qe_w_ref
                .handle_oauth2_scopemap_update(
                    client_auth_info.clone(),
                    group,
                    scopes,
                    filter,
                    kopid.eventid,
                )
                .await
        }
        "sup_scope_map" => {
            state
                .qe_w_ref
                .handle_oauth2_sup_scopemap_update(
                    client_auth_info.clone(),
                    group,
                    scopes,
                    filter,
                    kopid.eventid,
                )
                .await
        }
        _ => Err(OperationError::InvalidRequestState),
    };
    then_render_client(
        result,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

pub(crate) async fn delete_scope_map(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((uuid, kind)): Path<(Uuid, String)>,
    Form(form): Form<ScopeMapDeleteForm>,
) -> Response {
    let filter = client_filter(uuid);
    let result = match kind.as_str() {
        "scope_map" => {
            state
                .qe_w_ref
                .handle_oauth2_scopemap_delete(
                    client_auth_info.clone(),
                    form.group,
                    filter,
                    kopid.eventid,
                )
                .await
        }
        "sup_scope_map" => {
            state
                .qe_w_ref
                .handle_oauth2_sup_scopemap_delete(
                    client_auth_info.clone(),
                    form.group,
                    filter,
                    kopid.eventid,
                )
                .await
        }
        _ => Err(OperationError::InvalidRequestState),
    };
    then_render_client(
        result,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

#[derive(Deserialize)]
pub(crate) struct ClaimMapForm {
    claim: String,
    group: String,
    values: String,
}

pub(crate) async fn update_claim_map(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ClaimMapForm>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_oauth2_claimmap_update(
            client_auth_info.clone(),
            form.claim.trim().to_string(),
            form.group.trim().to_string(),
            split_values(&form.values),
            client_filter(uuid),
            kopid.eventid,
        )
        .await;
    then_render_client(
        result,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

#[derive(Deserialize)]
pub(crate) struct ClaimJoinForm {
    claim: String,
    join: Oauth2ClaimMapJoin,
}

pub(crate) async fn update_claim_join(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ClaimJoinForm>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_oauth2_claimmap_join_update(
            client_auth_info.clone(),
            form.claim,
            form.join,
            client_filter(uuid),
            kopid.eventid,
        )
        .await;
    then_render_client(
        result,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

#[derive(Deserialize)]
pub(crate) struct ClaimMapDeleteForm {
    claim: String,
    group: String,
}

pub(crate) async fn delete_claim_map(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ClaimMapDeleteForm>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_oauth2_claimmap_delete(
            client_auth_info.clone(),
            form.claim,
            form.group,
            client_filter(uuid),
            kopid.eventid,
        )
        .await;
    then_render_client(
        result,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}
