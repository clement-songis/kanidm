use crate::{
    credential::{CryptoPolicy, Password},
    prelude::*,
};
use kanidm_proto::internal::OperationError;
use std::{cmp::Ordering, fmt};

/// NT hash of an application password, kept only for Samba applications and
/// only when the user explicitly asked for it.
#[derive(Clone, PartialEq, Eq)]
pub struct NtHash {
    pub(crate) hash: Vec<u8>,
    pub(crate) set_at: u64,
}

#[derive(Clone)]
pub struct ApplicationPassword {
    pub uuid: Uuid,
    pub(crate) application: Uuid,
    pub(crate) label: String,
    pub(crate) password: Password,
    pub(crate) nt_hash: Option<NtHash>,
}

impl fmt::Debug for ApplicationPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplicationPassword")
            .field("uuid", &self.uuid)
            .field("application", &self.application)
            .field("label", &self.label)
            .field("nt_hash", &self.nt_hash.is_some())
            .finish()
    }
}

impl ApplicationPassword {
    pub fn new(
        application: Uuid,
        label: &str,
        cleartext: &str,
        policy: &CryptoPolicy,
        nt_hash_set_at: Option<Duration>,
    ) -> Result<ApplicationPassword, OperationError> {
        let pw = Password::new(policy, cleartext).map_err(|e| {
            error!(crypto_err = ?e);
            OperationError::CryptographyError
        })?;
        let ap = ApplicationPassword {
            uuid: Uuid::new_v4(),
            application,
            label: label.to_string(),
            password: pw,
            nt_hash: nt_hash_set_at.map(|set_at| NtHash {
                hash: kanidm_lib_crypto::nt_hash(cleartext),
                set_at: set_at.as_secs(),
            }),
        };
        Ok(ap)
    }
}

impl PartialEq for ApplicationPassword {
    fn eq(&self, other: &Self) -> bool {
        self.uuid == other.uuid
            || (self.application == other.application && self.label == other.label)
    }
}

impl Eq for ApplicationPassword {}

impl PartialOrd for ApplicationPassword {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ApplicationPassword {
    fn cmp(&self, other: &Self) -> Ordering {
        self.uuid.cmp(&other.uuid)
    }
}
