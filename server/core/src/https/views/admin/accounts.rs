//! Sections shared by the person and service account pages: POSIX, SSH keys and sessions.

use super::{
    common::{
        ensure_class, error_toast, format_datetime, rerender, AdminEntry, AttrFormPartial,
        FieldKind, FieldSpec,
    },
    persons, service_accounts,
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
    response::Response,
    Extension,
};
use axum_extra::extract::Form;
use kanidm_proto::{
    attribute::Attribute, internal::OperationError, scim_v1::server::ScimValueKanidm,
    v1::AccountUnixExtend,
};
use kanidmd_lib::{
    constants::EntryClass,
    filter::{f_eq, Filter},
    idm::authentication::ClientAuthInfo,
};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccountKind {
    Person,
    ServiceAccount,
}

impl AccountKind {
    pub(crate) fn path(&self) -> &'static str {
        match self {
            AccountKind::Person => "person",
            AccountKind::ServiceAccount => "service_account",
        }
    }

    pub(crate) fn class(&self) -> EntryClass {
        match self {
            AccountKind::Person => EntryClass::Person,
            AccountKind::ServiceAccount => EntryClass::ServiceAccount,
        }
    }
}

pub(crate) const ACCOUNT_SECTION_ATTRIBUTES: [Attribute; 5] = [
    Attribute::GidNumber,
    Attribute::LoginShell,
    Attribute::SshPublicKey,
    Attribute::UserAuthTokenSession,
    Attribute::ApiTokenSession,
];

pub(crate) const VALIDITY_FIELDS: [FieldSpec; 2] = [
    FieldSpec::new(
        Attribute::AccountValidFrom,
        "Valid from",
        FieldKind::DateTime,
        "RFC 3339. The account can not authenticate before this time; empty for no limit.",
    ),
    FieldSpec::new(
        Attribute::AccountExpire,
        "Expires at",
        FieldKind::DateTime,
        "RFC 3339. The account can not authenticate after this time; empty for no limit.",
    ),
];

pub(crate) const POSIX_FIELDS: [FieldSpec; 2] = [
    FieldSpec::new(
        Attribute::GidNumber,
        "GID number",
        FieldKind::Number,
        "Also the UID of the account.",
    ),
    FieldSpec::new(Attribute::LoginShell, "Login shell", FieldKind::Text, ""),
];

pub(crate) struct SshKeyView {
    pub label: String,
    pub key_type: String,
    pub fingerprint: String,
    pub comment: Option<String>,
}

pub(crate) struct SessionView {
    pub id: Uuid,
    pub label: String,
    pub issued_at: String,
    pub expires: String,
    pub revoked: bool,
    pub scope: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/account_sections_partial.html")]
pub(crate) struct AccountSections {
    pub kind: AccountKind,
    pub uuid: Uuid,
    pub can_unlock: bool,
    pub is_posix: bool,
    pub can_enable_posix: bool,
    pub posix_form: AttrFormPartial,
    pub show_ssh: bool,
    pub ssh_keys: Vec<SshKeyView>,
    pub can_add_ssh: bool,
    pub can_remove_ssh: bool,
    pub show_sessions: bool,
    pub sessions: Vec<SessionView>,
    pub can_destroy_sessions: bool,
}

impl AccountSections {
    pub(crate) fn new(kind: AccountKind, entry: &AdminEntry) -> Self {
        let is_posix = entry.has_class(EntryClass::PosixAccount);
        let action = format!("/ui/api/admin/{}/{}/attrs/posix", kind.path(), entry.uuid);
        AccountSections {
            kind,
            uuid: entry.uuid,
            can_unlock: entry.can_unlock,
            is_posix,
            can_enable_posix: entry.can_add(Attribute::Class),
            posix_form: entry.form("posix-form", action, &POSIX_FIELDS),
            show_ssh: entry.can_read(Attribute::SshPublicKey),
            ssh_keys: ssh_keys(entry),
            can_add_ssh: entry.can_add(Attribute::SshPublicKey),
            can_remove_ssh: entry.can_remove(Attribute::SshPublicKey),
            show_sessions: entry.can_read(Attribute::UserAuthTokenSession),
            sessions: auth_sessions(entry),
            can_destroy_sessions: entry.can_remove(Attribute::UserAuthTokenSession),
        }
    }
}

pub(crate) fn ssh_keys(entry: &AdminEntry) -> Vec<SshKeyView> {
    match entry.attrs.get(&Attribute::SshPublicKey) {
        Some(ScimValueKanidm::SshPublicKey(keys)) => keys
            .iter()
            .map(|key| SshKeyView {
                label: key.label.clone(),
                key_type: key.value.key_type.short_name.to_string(),
                fingerprint: key.value.fingerprint().hash,
                comment: key.value.comment.clone(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn auth_sessions(entry: &AdminEntry) -> Vec<SessionView> {
    match entry.attrs.get(&Attribute::UserAuthTokenSession) {
        Some(ScimValueKanidm::AuthSession(sessions)) => sessions
            .iter()
            .map(|session| SessionView {
                id: session.id,
                label: session.auth_type.clone(),
                issued_at: format_datetime(&session.issued_at),
                expires: session
                    .expires
                    .as_ref()
                    .map(format_datetime)
                    .unwrap_or_else(|| "never".to_string()),
                revoked: session.revoked.is_some(),
                scope: session.session_scope.clone(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn api_tokens(entry: &AdminEntry) -> Vec<SessionView> {
    match entry.attrs.get(&Attribute::ApiTokenSession) {
        Some(ScimValueKanidm::ApiToken(tokens)) => tokens
            .iter()
            .map(|token| SessionView {
                id: token.id,
                label: token.label.clone(),
                issued_at: format_datetime(&token.issued_at),
                expires: token
                    .expires
                    .as_ref()
                    .map(format_datetime)
                    .unwrap_or_else(|| "never".to_string()),
                revoked: false,
                scope: token.scope.clone(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Renders the account page again after a change to what it lists.
pub(crate) async fn render_account(
    kind: AccountKind,
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    uuid: Uuid,
) -> Result<Response, OperationError> {
    Ok(match kind {
        AccountKind::Person => {
            rerender(persons::person_partial(state, kopid, client_auth_info, uuid).await?)
        }
        AccountKind::ServiceAccount => rerender(
            service_accounts::service_account_partial(state, kopid, client_auth_info, uuid).await?,
        ),
    })
}

/// Runs `result`, then shows the account page again, or the error as a toast.
pub(crate) async fn then_render(
    result: Result<(), OperationError>,
    kind: AccountKind,
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    domain_info: &crate::https::extractors::DomainInfoRead,
    uuid: Uuid,
) -> Response {
    match result {
        Ok(()) => render_account(kind, state, kopid, client_auth_info, uuid).await,
        Err(err) => Err(err),
    }
    .unwrap_or_else(|err| error_toast(kopid, domain_info, err))
}

#[derive(Deserialize)]
pub(crate) struct PosixEnableForm {
    gidnumber: Option<String>,
}

pub(crate) async fn posix_enable(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((kind, uuid)): Path<(AccountKind, Uuid)>,
    Form(form): Form<PosixEnableForm>,
) -> Response {
    let gidnumber = match form
        .gidnumber
        .as_deref()
        .map(str::trim)
        .filter(|gid| !gid.is_empty())
        .map(str::parse::<u32>)
        .transpose()
    {
        Ok(gidnumber) => gidnumber,
        Err(_) => {
            return error_toast(
                &kopid,
                &domain_info,
                OperationError::InvalidAttribute("gidnumber".to_string()),
            )
        }
    };
    let result = async {
        ensure_class(&state, &kopid, &client_auth_info, uuid, kind.class()).await?;
        state
            .qe_w_ref
            .handle_idmaccountunixextend(
                client_auth_info.clone(),
                uuid.to_string(),
                AccountUnixExtend {
                    gidnumber,
                    shell: None,
                },
                kopid.eventid,
            )
            .await
    }
    .await;
    then_render(
        result,
        kind,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

#[derive(Deserialize)]
pub(crate) struct SshKeyAddForm {
    label: String,
    key: String,
}

pub(crate) async fn ssh_key_add(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((kind, uuid)): Path<(AccountKind, Uuid)>,
    Form(form): Form<SshKeyAddForm>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_sshkeycreate(
            client_auth_info.clone(),
            uuid.to_string(),
            form.label.trim(),
            form.key.trim(),
            filter_all!(f_eq(Attribute::Class, kind.class().into())),
            kopid.eventid,
        )
        .await;
    then_render(
        result,
        kind,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

#[derive(Deserialize)]
pub(crate) struct SshKeyRemoveForm {
    label: String,
}

pub(crate) async fn ssh_key_remove(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((kind, uuid)): Path<(AccountKind, Uuid)>,
    Form(form): Form<SshKeyRemoveForm>,
) -> Response {
    let result = state
        .qe_w_ref
        .handle_removeattributevalues(
            client_auth_info.clone(),
            uuid.to_string(),
            Attribute::SshPublicKey.to_string(),
            vec![form.label],
            filter_all!(f_eq(Attribute::Class, kind.class().into())),
            kopid.eventid,
        )
        .await;
    then_render(
        result,
        kind,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}

pub(crate) async fn session_destroy(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((kind, uuid, session_id)): Path<(AccountKind, Uuid, Uuid)>,
) -> Response {
    let result = async {
        ensure_class(&state, &kopid, &client_auth_info, uuid, kind.class()).await?;
        state
            .qe_w_ref
            .handle_account_user_auth_token_destroy(
                client_auth_info.clone(),
                uuid.to_string(),
                session_id,
                kopid.eventid,
            )
            .await
    }
    .await;
    then_render(
        result,
        kind,
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        uuid,
    )
    .await
}
