use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone, ToSchema, Eq, PartialEq)]
pub enum OutboundMessage {
    TestMessageV1 {
        display_name: String,
    },
    CredentialResetV1 {
        display_name: String,
        intent_id: String,
        #[serde(with = "time::serde::timestamp")]
        expiry_time: OffsetDateTime,
    },
    AccountSignupRequestV1 {
        username: String,
        intent_id: String,
        #[serde(with = "time::serde::timestamp")]
        expiry_time: OffsetDateTime,
    },
    /// Not a mail: queued as a `hook_event` entry for kanidm-hook-runner.
    HookEventV1 {
        event: HookEventKind,
        object: HookObjectKind,
        uuid: Uuid,
        name: String,
        /// Set when the event renamed the object.
        previous_name: Option<String>,
        /// Attributes that changed, for `updated` events.
        changed: Vec<String>,
    },
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, ToSchema, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum HookEventKind {
    Created,
    Updated,
    Deleted,
}

impl HookEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Deleted => "deleted",
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, ToSchema, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum HookObjectKind {
    Person,
    Group,
}

impl HookObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Group => "group",
        }
    }
}

impl OutboundMessage {
    pub fn display_type(&self) -> &'static str {
        match self {
            Self::TestMessageV1 { .. } => "test_message_v1",
            Self::CredentialResetV1 { .. } => "credential_reset_v1",
            Self::AccountSignupRequestV1 { .. } => "account_signup_request_v1",
            Self::HookEventV1 { .. } => "hook_event_v1",
        }
    }
}
