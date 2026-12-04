#![allow(clippy::result_large_err)]

use super::common::{
    error_toast, fetch_entry, rerender, save_fields, toast_result, uat_can_rw, update_image,
    AdminEntry, AdminSections, AttrFormPartial, FieldKind, FieldSpec, Section, Viewer,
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
    internal::{OperationError, UserAuthToken},
};
use kanidmd_lib::{
    constants::{EntryClass, UUID_DOMAIN_INFO, UUID_SYSTEM_CONFIG},
    filter::{f_eq, f_id, f_pres, Filter},
    idm::authentication::ClientAuthInfo,
    prelude::PartialValue,
};
use uuid::Uuid;

const DOMAIN_FIELDS: [FieldSpec; 5] = [
    FieldSpec::new(
        Attribute::DomainDisplayName,
        "Display name",
        FieldKind::Text,
        "Shown in the navigation bar, on the login page and in emails.",
    ),
    FieldSpec::new(
        Attribute::DomainLdapBasedn,
        "LDAP base DN",
        FieldKind::Text,
        "Empty to derive it from the domain name.",
    ),
    FieldSpec::new(
        Attribute::LdapMaxQueryableAttrs,
        "LDAP queryable attributes",
        FieldKind::Number,
        "Maximum number of attributes an LDAP search may request.",
    ),
    FieldSpec::new(
        Attribute::LdapAllowUnixPwBind,
        "LDAP binds with POSIX passwords",
        FieldKind::Bool,
        "Lets LDAP clients bind with the POSIX password of an account.",
    ),
    FieldSpec::new(
        Attribute::DomainAllowAccountRecovery,
        "Account recovery",
        FieldKind::Bool,
        "Lets people who lost their credentials ask for a reset link by email.",
    ),
];

const SYSTEM_FIELDS: [FieldSpec; 2] = [
    FieldSpec::new(
        Attribute::BadlistPassword,
        "Password badlist",
        FieldKind::Multi,
        "Passwords nobody may use, one per line.",
    ),
    FieldSpec::new(
        Attribute::DeniedName,
        "Denied names",
        FieldKind::Multi,
        "Names that no account or group may take, one per line.",
    ),
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct DomainView {
    navbar_ctx: NavbarCtx,
    partial: DomainPartial,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_domain_partial.html")]
struct DomainPartial {
    domain: AdminEntry,
    domain_form: AttrFormPartial,
    system_form: AttrFormPartial,
    sections: AdminSections,
}

pub(crate) async fn view_domain_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let domain_attrs: Vec<Attribute> = DOMAIN_FIELDS
        .iter()
        .map(|spec| spec.attr.clone())
        .chain([Attribute::DomainName, Attribute::Image])
        .collect();
    let domain = fetch_entry(
        &state,
        &kopid,
        &client_auth_info,
        UUID_DOMAIN_INFO.to_string(),
        EntryClass::DomainInfo,
        &domain_attrs,
    )
    .await
    .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let viewer = Viewer::load(&state, &kopid, &client_auth_info).await;
    let can_unlock = viewer.can_unlock(Section::Domain);
    let domain = domain.unlockable(can_unlock);
    let system_attrs: Vec<Attribute> = SYSTEM_FIELDS.iter().map(|spec| spec.attr.clone()).collect();
    let system = fetch_entry(
        &state,
        &kopid,
        &client_auth_info,
        UUID_SYSTEM_CONFIG.to_string(),
        EntryClass::SystemConfig,
        &system_attrs,
    )
    .await
    // Only system administrators may read the system configuration.
    .ok()
    .map(|system| system.unlockable(can_unlock));

    let partial = DomainPartial {
        sections: viewer.sections(),
        domain_form: domain.form(
            "domain-settings",
            "/ui/api/admin/domain/attrs/domain".to_string(),
            &DOMAIN_FIELDS,
        ),
        system_form: system
            .map(|system| {
                system.form(
                    "system-settings",
                    "/ui/api/admin/domain/attrs/system".to_string(),
                    &SYSTEM_FIELDS,
                )
            })
            .unwrap_or_else(|| AttrFormPartial::empty("system-settings")),
        domain,
    };
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl("/ui/admin/domain".to_string());
    Ok(if is_htmx {
        (push_url, partial).into_response()
    } else {
        (
            push_url,
            DomainView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial,
                title: "Domain".to_string(),
            },
        )
            .into_response()
    })
}

pub(crate) async fn save_domain_attrs(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(section): Path<String>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (uuid, class, specs): (Uuid, EntryClass, &[FieldSpec]) = match section.as_str() {
        "domain" => (UUID_DOMAIN_INFO, EntryClass::DomainInfo, &DOMAIN_FIELDS),
        "system" => (UUID_SYSTEM_CONFIG, EntryClass::SystemConfig, &SYSTEM_FIELDS),
        _ => return error_toast(&kopid, &domain_info, OperationError::InvalidRequestState),
    };
    let result = save_fields(&state, &kopid, &client_auth_info, uuid, class, specs, &form).await;
    toast_result(&kopid, &domain_info, result)
}

fn domain_filter() -> Filter<kanidmd_lib::filter::FilterInvalid> {
    filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(UUID_DOMAIN_INFO)))
}

pub(crate) async fn set_domain_image(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    multipart: Multipart,
) -> Response {
    update_image(
        &state,
        &kopid,
        &domain_info,
        client_auth_info,
        domain_filter(),
        Some(multipart),
    )
    .await
}

pub(crate) async fn remove_domain_image(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Response {
    update_image(
        &state,
        &kopid,
        &domain_info,
        client_auth_info,
        domain_filter(),
        None,
    )
    .await
}

pub(crate) struct RecycledView {
    uuid: String,
    name: String,
    classes: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct RecycleBinView {
    navbar_ctx: NavbarCtx,
    partial: RecycleBinPartial,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_recycle_bin_partial.html")]
struct RecycleBinPartial {
    entries: Vec<RecycledView>,
    allowed: bool,
    can_rw: bool,
    can_unlock: bool,
    sections: AdminSections,
}

/// Classes every entry has, left out of the list to keep the kind of entry readable.
const COMMON_CLASSES: [&str; 3] = ["object", "memberof", "recycled"];

async fn recycle_bin_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
) -> Result<RecycleBinPartial, OperationError> {
    let viewer = Viewer::load(state, kopid, client_auth_info).await;
    let allowed = viewer.uses(Section::RecycleBin);
    if !allowed {
        return Ok(RecycleBinPartial {
            entries: Vec::new(),
            allowed,
            can_rw: false,
            can_unlock: false,
            sections: viewer.sections(),
        });
    }
    let entries = state
        .qe_r_ref
        .handle_internalsearchrecycled(
            client_auth_info.clone(),
            filter_all!(f_pres(Attribute::Class)),
            Some(vec![
                Attribute::Uuid.to_string(),
                Attribute::Name.to_string(),
                Attribute::Spn.to_string(),
                Attribute::Class.to_string(),
            ]),
            kopid.eventid,
        )
        .await?;
    let mut entries: Vec<RecycledView> = entries
        .into_iter()
        .map(|entry| {
            let first = |attr: Attribute| {
                entry
                    .attrs
                    .get(attr.as_str())
                    .and_then(|values| values.first().cloned())
            };
            RecycledView {
                name: first(Attribute::Spn)
                    .or_else(|| first(Attribute::Name))
                    .unwrap_or_default(),
                classes: entry
                    .attrs
                    .get(Attribute::Class.as_str())
                    .map(|classes| {
                        classes
                            .iter()
                            .filter(|class| !COMMON_CLASSES.contains(&class.as_str()))
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default(),
                uuid: first(Attribute::Uuid).unwrap_or_default(),
            }
        })
        .collect();
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(RecycleBinPartial {
        entries,
        allowed,
        can_rw: uat_can_rw(client_auth_info),
        can_unlock: viewer.can_unlock(Section::RecycleBin),
        sections: viewer.sections(),
    })
}

pub(crate) async fn view_recycle_bin_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let partial = recycle_bin_partial(&state, &kopid, &client_auth_info)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let push_url = HxPushUrl("/ui/admin/recycle_bin".to_string());
    Ok(if is_htmx {
        (push_url, partial).into_response()
    } else {
        (
            push_url,
            RecycleBinView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial,
                title: "Recycle bin".to_string(),
            },
        )
            .into_response()
    })
}

pub(crate) async fn revive_recycled(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_reviverecycled(
            client_auth_info.clone(),
            filter_all!(f_id(&uuid.to_string())),
            kopid.eventid,
        )
        .await;
    let rendered = match result {
        Ok(()) => recycle_bin_partial(&state, &kopid, &client_auth_info).await,
        Err(err) => Err(err),
    };
    match rendered {
        Ok(partial) => rerender(partial),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}
