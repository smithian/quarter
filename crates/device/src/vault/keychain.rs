//! Software secrets in the login keychain: generic-password items, service
//! `pdsswarm`, account `{vault_id}/{name}`.

use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};
use zeroize::Zeroizing;

use super::{SecretStore, VaultError};

pub const SERVICE: &str = "pdsswarm";

/// errSecItemNotFound.
const NOT_FOUND: i32 = -25300;

#[derive(Clone, Debug, Default)]
pub struct KeychainSecretStore;

impl KeychainSecretStore {
    pub fn new() -> Self {
        KeychainSecretStore
    }
}

impl SecretStore for KeychainSecretStore {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        match get_generic_password(SERVICE, account) {
            Ok(v) => Ok(Some(Zeroizing::new(v))),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(VaultError::Secrets(e.to_string())),
        }
    }

    fn put(&self, account: &str, secret: &[u8]) -> Result<(), VaultError> {
        set_generic_password(SERVICE, account, secret)
            .map_err(|e| VaultError::Secrets(e.to_string()))
    }

    fn delete(&self, account: &str) -> Result<(), VaultError> {
        match delete_generic_password(SERVICE, account) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == NOT_FOUND => Ok(()),
            Err(e) => Err(VaultError::Secrets(e.to_string())),
        }
    }
}
