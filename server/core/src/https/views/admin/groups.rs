#![allow(clippy::result_large_err)]

use super::common::{
    error_toast, fetch_entry, rerender, save_fields, toast_result, uat_can_rw, AdminEntry,
    AdminSections, AttrFormPartial, FieldKind, FieldSpec, SavedToast, Section, Viewer,
};
use crate::https::{
    errors::WebError,
    extractors::{DomainInfo, DomainInfoRead, VerifiedClientInformation},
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
use futures_util::TryFutureExt;
use kanidm_proto::{
    attribute::Attribute,
    internal::{OperationError, SchemaError, UserAuthToken},
    scim_v1::{
        client::ScimEntryPostGeneric,
        server::{
            ScimEffectiveAccess, ScimEntryKanidm, ScimGroup, ScimListResponse, ScimReference,
            ScimValueKanidm,
        },
        JsonValue, ScimEntryGetQuery, ScimFilter,
    },
    v1::GroupUnixExtend,
};
use kanidmd_lib::{
    constants::EntryClass,
    filter::{f_eq, Filter},
    idm::authentication::ClientAuthInfo,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

pub const GROUP_ATTRIBUTES: [Attribute; 4] = [
    Attribute::Uuid,
    Attribute::Name,
    Attribute::Description,
    Attribute::Member,
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
pub(crate) struct GroupsView {
    navbar_ctx: NavbarCtx,
    partial: GroupsPartialView,
    title: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_groups_partial.html")]
struct GroupsPartialView {
    groups: Vec<(ScimGroup, ScimEffectiveAccess)>,
    can_rw: bool,
    can_create: bool,
    sections: AdminSections,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_panel_template.html")]
struct GroupView {
    partial: GroupViewPartial,
    navbar_ctx: NavbarCtx,
    title: String,
}

const GROUP_VIEW_ATTRIBUTES: [Attribute; 17] = [
    Attribute::Uuid,
    Attribute::Name,
    Attribute::Spn,
    Attribute::Description,
    Attribute::Mail,
    Attribute::EntryManagedBy,
    Attribute::Member,
    Attribute::GidNumber,
    Attribute::AuthSessionExpiry,
    Attribute::PrivilegeExpiry,
    Attribute::CredentialTypeMinimum,
    Attribute::AuthPasswordMinimumLength,
    Attribute::WebauthnAttestationCaList,
    Attribute::LimitSearchMaxResults,
    Attribute::LimitSearchMaxFilterTest,
    Attribute::AllowPrimaryCredFallback,
    Attribute::Class,
];

const GROUP_DETAIL_FIELDS: [FieldSpec; 4] = [
    FieldSpec::new(Attribute::Name, "Name", FieldKind::Text, ""),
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
        "Name of the group or account allowed to manage this group.",
    ),
];

const GROUP_POSIX_FIELDS: [FieldSpec; 1] = [FieldSpec::new(
    Attribute::GidNumber,
    "GID number",
    FieldKind::Number,
    "",
)];

const GROUP_POLICY_FIELDS: [FieldSpec; 8] = [
    FieldSpec::new(
        Attribute::AuthSessionExpiry,
        "Session expiry",
        FieldKind::Number,
        "Maximum session length, in seconds.",
    ),
    FieldSpec::new(
        Attribute::PrivilegeExpiry,
        "Privilege expiry",
        FieldKind::Number,
        "How long privileges stay elevated after re-authenticating, in seconds.",
    ),
    FieldSpec::new(
        Attribute::CredentialTypeMinimum,
        "Credential type minimum",
        FieldKind::Text,
        "Weakest credential members may authenticate with: any, mfa, passkey or attested_passkey.",
    ),
    FieldSpec::new(
        Attribute::AuthPasswordMinimumLength,
        "Password minimum length",
        FieldKind::Number,
        "",
    ),
    FieldSpec::new(
        Attribute::WebauthnAttestationCaList,
        "WebAuthn attestation CAs",
        FieldKind::WriteOnly,
        "Paste a list made with fido-mds-tool to only accept those passkeys; empty keeps the current list.",
    ),
    FieldSpec::new(
        Attribute::LimitSearchMaxResults,
        "Search result limit",
        FieldKind::Number,
        "Maximum number of entries a search may return.",
    ),
    FieldSpec::new(
        Attribute::LimitSearchMaxFilterTest,
        "Search filter test limit",
        FieldKind::Number,
        "Maximum number of entries examined by a partially indexed search.",
    ),
    FieldSpec::new(
        Attribute::AllowPrimaryCredFallback,
        "Primary credential fallback",
        FieldKind::Bool,
        "Whether the primary password may be used to log in when no POSIX password is set.",
    ),
];

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_group_view_partial.html")]
struct GroupViewPartial {
    entry: AdminEntry,
    members: Vec<ScimReference>,
    details_form: AttrFormPartial,
    posix_form: AttrFormPartial,
    policy_form: AttrFormPartial,
    sections: AdminSections,
}

#[derive(Template, WebTemplate)]
#[template(
    ext = "html",
    source = "\
(% include \"admin/admin_group_member_entry_partial.html\" %)\
(% include \"admin/saved_toast.html\" %)\
"
)]
struct GroupMemberEntryResponse {
    group_uuid: Uuid,
    member_name: String,
    can_edit_member: bool,
}

async fn group_partial(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    uuid: Uuid,
) -> Result<GroupViewPartial, OperationError> {
    let entry = fetch_entry(
        state,
        kopid,
        client_auth_info,
        uuid.to_string(),
        EntryClass::Group,
        &GROUP_VIEW_ATTRIBUTES,
    )
    .await?;
    let viewer = Viewer::load(state, kopid, client_auth_info).await;
    let entry = entry.unlockable(viewer.can_unlock(Section::Groups));
    let members = match entry.attrs.get(&Attribute::Member) {
        Some(ScimValueKanidm::EntryReferences(members)) => members.clone(),
        _ => Vec::new(),
    };
    Ok(GroupViewPartial {
        details_form: entry.form(
            "group-details",
            format!("/ui/api/admin/group/{uuid}/attrs/details"),
            &GROUP_DETAIL_FIELDS,
        ),
        posix_form: entry.form(
            "group-posix",
            format!("/ui/api/admin/group/{uuid}/attrs/posix"),
            &GROUP_POSIX_FIELDS,
        ),
        policy_form: entry.form(
            "group-policy",
            format!("/ui/api/admin/group/{uuid}/attrs/policy"),
            &GROUP_POLICY_FIELDS,
        ),
        sections: viewer.sections(),
        members,
        entry,
    })
}

pub(crate) async fn view_group_view_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    let group_partial = group_partial(&state, &kopid, &client_auth_info, uuid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let push_url = HxPushUrl(format!("/ui/admin/group/{uuid}/view"));
    Ok(if is_htmx {
        (push_url, group_partial).into_response()
    } else {
        let title = format!("Group - {}", group_partial.entry.text(Attribute::Name));
        (
            push_url,
            GroupView {
                partial: group_partial,
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                title,
            },
        )
            .into_response()
    })
}

pub(crate) async fn save_group_attrs(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((uuid, section)): Path<(Uuid, String)>,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (class, specs): (EntryClass, &[FieldSpec]) = match section.as_str() {
        "details" => (EntryClass::Group, &GROUP_DETAIL_FIELDS),
        "posix" => (EntryClass::PosixGroup, &GROUP_POSIX_FIELDS),
        "policy" => (EntryClass::AccountPolicy, &GROUP_POLICY_FIELDS),
        _ => return error_toast(&kopid, &domain_info, OperationError::InvalidRequestState),
    };
    let result = save_fields(&state, &kopid, &client_auth_info, uuid, class, specs, &form).await;
    toast_result(&kopid, &domain_info, result)
}

async fn then_render_group(
    result: Result<(), OperationError>,
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    domain_info: &DomainInfoRead,
    uuid: Uuid,
) -> Response {
    let rendered = match result {
        Ok(()) => group_partial(state, kopid, client_auth_info, uuid).await,
        Err(err) => Err(err),
    };
    match rendered {
        Ok(partial) => rerender(partial),
        Err(err) => error_toast(kopid, domain_info, err),
    }
}

#[derive(Deserialize)]
pub(crate) struct PosixEnableForm {
    gidnumber: Option<String>,
}

pub(crate) async fn enable_group_posix(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
    Form(form): Form<PosixEnableForm>,
) -> Response {
    let Ok(gidnumber) = form
        .gidnumber
        .as_deref()
        .map(str::trim)
        .filter(|gid| !gid.is_empty())
        .map(str::parse::<u32>)
        .transpose()
    else {
        return error_toast(
            &kopid,
            &domain_info,
            OperationError::InvalidAttribute(Attribute::GidNumber.to_string()),
        );
    };
    let result = state
        .qe_w_ref
        .handle_idmgroupunixextend(
            client_auth_info.clone(),
            uuid.to_string(),
            GroupUnixExtend { gidnumber },
            kopid.eventid,
        )
        .await;
    then_render_group(
        result,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

pub(crate) async fn enable_group_policy(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(uuid): Path<Uuid>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_appendattribute(
            client_auth_info.clone(),
            uuid.to_string(),
            Attribute::Class.to_string(),
            vec![EntryClass::AccountPolicy.to_string()],
            filter_all!(f_eq(Attribute::Class, EntryClass::Group.into())),
            kopid.eventid,
        )
        .await;
    then_render_group(
        result,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

pub(crate) async fn view_groups_get(
    State(state): State<ServerState>,
    HxRequest(is_htmx): HxRequest,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let groups = get_groups_info(state.clone(), &kopid, client_auth_info.clone()).await?;
    let viewer = Viewer::load(&state, &kopid, &client_auth_info).await;
    let groups_partial = GroupsPartialView {
        groups,
        can_rw: uat_can_rw(&client_auth_info),
        can_create: viewer.can_create(Section::Groups),
        sections: viewer.sections(),
    };
    let uat: &UserAuthToken = client_auth_info
        .pre_validated_uat()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let push_url = HxPushUrl("/ui/admin/groups".to_string());
    Ok(if is_htmx {
        (push_url, groups_partial).into_response()
    } else {
        (
            push_url,
            GroupsView {
                navbar_ctx: NavbarCtx::new(domain_info, &uat.ui_hints),
                partial: groups_partial,
                title: "Groups".to_string(),
            },
        )
            .into_response()
    })
}

async fn get_groups_info(
    state: ServerState,
    kopid: &KOpId,
    client_auth_info: ClientAuthInfo,
) -> Result<Vec<(ScimGroup, ScimEffectiveAccess)>, WebError> {
    let filter = ScimFilter::Equal(Attribute::Class.into(), EntryClass::Group.into());

    let base: ScimListResponse = state
        .qe_r_ref
        .scim_entry_search(
            client_auth_info.clone(),
            kopid.eventid,
            filter,
            ScimEntryGetQuery {
                attributes: Some(Vec::from(GROUP_ATTRIBUTES)),
                ext_access_check: true,
                sort_by: Some(Attribute::Name),
                ..Default::default()
            },
        )
        .await?;

    let groups: Vec<_> = base
        .resources
        .into_iter()
        // TODO: Filtering away unsuccessful entries may not be desired.
        .filter_map(scimentry_into_groupinfo)
        .collect();

    Ok(groups)
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/admin_group_entry_partial.html")]
struct GroupEntryResponse {
    group_uuid: Uuid,
    group_name: String,
    can_delete: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AddGroupForm {
    name: String,
}

pub(crate) async fn create_group(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Form(query): Form<AddGroupForm>,
) -> axum::response::Result<Response> {
    let name = query.name.to_string();

    let entry = ScimEntryPostGeneric {
        attrs: BTreeMap::from([(Attribute::Name, JsonValue::String(name.clone()))]),
    };

    info!("Attempting to create group '{name}'");

    // Try creating the user
    let creation_result = state
        .qe_w_ref
        .scim_entry_create(
            client_auth_info.clone(),
            kopid.eventid,
            &[EntryClass::Group],
            entry,
        )
        .await;

    match creation_result {
        Ok(scim_entry) => {
            info!("Creation of group '{name}' successful.");

            Ok((GroupEntryResponse {
                group_uuid: scim_entry.header.id,
                group_name: name,
                can_delete: true,
            })
            .into_response())
        }

        Err(OperationError::AttributeUniqueness(ref attributes))
            if attributes.contains(&Attribute::Name) =>
        {
            Ok((ErrorToastPartial {
                err_code: OperationError::UI0009GroupAlreadyExists,
                operation_id: kopid.eventid,
            })
            .into_response())
        }
        Err(OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(details)))
            if details == "name" =>
        {
            Ok((ErrorToastPartial {
                err_code: OperationError::UI0011InvalidGroupName,
                operation_id: kopid.eventid,
            })
            .into_response())
        }
        Err(err) => Err(HtmxError::new(&kopid, err, domain_info.clone()).into()),
    }
}

// TODO: Is rehook_string_list_removers from server/core/static/external/forms.js relevant?
pub(crate) async fn remove_group(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    Path(group_id): Path<String>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Response {
    let result = state
        .qe_w_ref
        .scim_entry_id_delete(
            client_auth_info.clone(),
            kopid.eventid,
            group_id,
            EntryClass::Group,
        )
        .await;
    match result {
        Ok(()) => (SavedToast {}).into_response(),
        Err(err) => error_toast(&kopid, &domain_info, err),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AddMemberForm {
    member: String,
}

pub(crate) async fn add_member(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(group_uuid): Path<Uuid>,
    // Form must be the last parameter because it consumes the request body
    Form(query): Form<AddMemberForm>,
) -> axum::response::Result<Response> {
    let filter = filter_all!(f_eq(Attribute::Class, EntryClass::Group.into()));

    let get_group_members_query = ScimEntryGetQuery {
        attributes: Some(vec![Attribute::Member]),
        ext_access_check: false,
        sort_by: None,
        sort_order: None,
        start_index: None,
        count: None,
        filter: None,
    };
    let get_member_query = ScimEntryGetQuery {
        attributes: Some(vec![Attribute::Spn]),
        ext_access_check: false,
        sort_by: None,
        sort_order: None,
        start_index: None,
        count: None,
        filter: None,
    };
    let group_uuid_str = String::from(group_uuid);
    let group_before = state
        .qe_r_ref
        .scim_entry_id_get(
            client_auth_info.clone(),
            kopid.eventid,
            group_uuid_str.clone(),
            EntryClass::Group,
            get_group_members_query.clone(),
        )
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))
        .await?;

    // Try adding the target_member into the group.
    state
        .qe_w_ref
        .handle_appendattribute(
            client_auth_info.clone(),
            group_uuid_str.clone(),
            "member".to_string(),
            vec![query.member.clone()],
            filter,
            kopid.eventid,
        )
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))
        .await?;

    let group_after = state
        .qe_r_ref
        .scim_entry_id_get(
            client_auth_info.clone(),
            kopid.eventid,
            group_uuid_str.clone(),
            EntryClass::Group,
            get_group_members_query,
        )
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))
        .await?;

    let old_members_count = if let Some(ScimValueKanidm::EntryReferences(members_before)) =
        group_before.attrs.get(&Attribute::Member)
    {
        members_before.len()
    } else {
        0
    };
    let new_members_count = if let Some(ScimValueKanidm::EntryReferences(members_after)) =
        group_after.attrs.get(&Attribute::Member)
    {
        members_after.len()
    } else {
        0
    };

    if old_members_count + 1 == new_members_count {
        let added_member_scim = state
            .qe_r_ref
            .scim_entry_id_get(
                client_auth_info.clone(),
                kopid.eventid,
                query.member.clone(),
                EntryClass::Object,
                get_member_query,
            )
            .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))
            .await?;

        let Some(ScimValueKanidm::String(added_member_spn)) =
            added_member_scim.attrs.get(&Attribute::Spn)
        else {
            return Ok((ErrorToastPartial {
                err_code: OperationError::UI0004MemberAlreadyExists,
                operation_id: kopid.eventid,
            })
            .into_response());
        };

        // New entry + saved toast.
        Ok((GroupMemberEntryResponse {
            group_uuid,
            member_name: added_member_spn.to_string(),
            can_edit_member: true,
        })
        .into_response())
    } else {
        // Duplicate entry toast.
        Ok((ErrorToastPartial {
            err_code: OperationError::UI0004MemberAlreadyExists,
            operation_id: kopid.eventid,
        })
        .into_response())
    }
}

pub(crate) async fn remove_member(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(group_uuid): Path<Uuid>,
    // Form must be the last parameter because it consumes the request body
    Form(query): Form<AddMemberForm>,
) -> axum::response::Result<Response> {
    let filter = filter_all!(f_eq(Attribute::Class, EntryClass::Group.into()));

    state
        .qe_w_ref
        .handle_removeattributevalues(
            client_auth_info.clone(),
            String::from(group_uuid),
            "member".to_string(),
            vec![query.member],
            filter,
            kopid.eventid,
        )
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))
        .await?;

    // return floating notification: saved/failed
    Ok((SavedToast {}).into_response())
}

fn scimentry_into_groupinfo(
    scim_entry: ScimEntryKanidm,
) -> Option<(ScimGroup, ScimEffectiveAccess)> {
    let scim_effective_access = scim_entry.ext_access_check.clone()?; // TODO: This should be an error msg.
    let group = ScimGroup::try_from(scim_entry).ok()?;

    Some((group, scim_effective_access))
}
