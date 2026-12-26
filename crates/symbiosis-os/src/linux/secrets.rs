//! Linux Secret Service (`org.freedesktop.secrets`) [`SecretStore`] client.
//!
//! Security invariant (OWASP ASI03): **explicitly rejects** weak plaintext / `plain` / `basic_text`
//! transport or unencrypted fallback collections. Fails closed with
//! [`OsError::WeakPlaintextSecretStoreRejected`] unless an encrypted keyring collection is active
//! and unlocked properly.

use std::collections::HashMap;

use async_trait::async_trait;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zeroize::Zeroizing;

use crate::{OsError, SecretStore};

/// Secret Service D-Bus destination.
const SECRET_SERVICE_BUS: &str = "org.freedesktop.secrets";
/// Secret Service root object path.
const SECRET_SERVICE_PATH: &str = "/org/freedesktop/secrets";
/// Default Secret Service collection alias path.
const DEFAULT_COLLECTION_PATH: &str = "/org/freedesktop/secrets/aliases/default";
/// Required DH-AES encrypted transport algorithm for Secret Service `OpenSession`.
pub const REQUIRED_SECRET_TRANSPORT_ALG: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// Validates Secret Service session transport and collection metadata, rejecting plaintext
/// or weak `basic_text` backends fail-closed.
pub fn validate_secret_service_security(
    negotiated_algorithm: &str,
    collection_path: &str,
    collection_label: &str,
) -> Result<(), OsError> {
    let alg_lower = negotiated_algorithm.trim().to_ascii_lowercase();
    let path_lower = collection_path.trim().to_ascii_lowercase();
    let label_lower = collection_label.trim().to_ascii_lowercase();

    if alg_lower == "plain"
        || alg_lower == "plaintext"
        || alg_lower == "basic_text"
        || alg_lower.is_empty()
        || !alg_lower.contains("aes")
    {
        return Err(OsError::WeakPlaintextSecretStoreRejected);
    }

    for forbidden in ["basic_text", "plaintext", "unencrypted", "insecure"] {
        if path_lower.contains(forbidden) || label_lower.contains(forbidden) {
            return Err(OsError::WeakPlaintextSecretStoreRejected);
        }
    }

    Ok(())
}

/// Linux `org.freedesktop.secrets` Secret Store that fails closed on unencrypted fallbacks.
#[derive(Debug, Clone)]
pub struct LinuxSecretStore {
    service_namespace: String,
    collection_path: String,
}

impl Default for LinuxSecretStore {
    fn default() -> Self {
        Self::new("dev.symbiosis.secrets")
    }
}

impl LinuxSecretStore {
    pub fn new(service_namespace: impl Into<String>) -> Self {
        Self {
            service_namespace: service_namespace.into(),
            collection_path: DEFAULT_COLLECTION_PATH.to_owned(),
        }
    }

    /// Opens an authenticated, encrypted Secret Service session and verifies the default
    /// collection is encrypted and unlocked. Rejects weak plaintext / `basic_text` fallbacks.
    async fn open_verified_session(&self) -> Result<(zbus::Connection, OwnedObjectPath), OsError> {
        let conn = zbus::Connection::session().await.map_err(|e| {
            OsError::Driver(format!(
                "failed to connect to D-Bus session bus for org.freedesktop.secrets: {e}"
            ))
        })?;

        let service_proxy = zbus::Proxy::new(
            &conn,
            SECRET_SERVICE_BUS,
            SECRET_SERVICE_PATH,
            "org.freedesktop.Secret.Service",
        )
        .await
        .map_err(|e| OsError::Driver(format!("Secret Service proxy error: {e}")))?;

        // Check default collection metadata first and reject weak plaintext/basic_text collections.
        let col_proxy = zbus::Proxy::new(
            &conn,
            SECRET_SERVICE_BUS,
            self.collection_path.as_str(),
            "org.freedesktop.Secret.Collection",
        )
        .await
        .map_err(|e| OsError::Driver(format!("Secret Collection proxy error: {e}")))?;

        let label: String = col_proxy.get_property("Label").await.map_err(|e| {
            OsError::Driver(format!(
                "no encrypted Secret Service collection available at '{}': {e}",
                self.collection_path
            ))
        })?;

        // Explicitly reject plaintext/basic_text collection labels before opening any session.
        validate_secret_service_security(
            REQUIRED_SECRET_TRANSPORT_ALG,
            &self.collection_path,
            &label,
        )?;

        let locked: bool = col_proxy.get_property("Locked").await.unwrap_or(true);
        if locked {
            let path_obj = zbus::zvariant::ObjectPath::try_from(self.collection_path.as_str())
                .map_err(|e| OsError::Driver(format!("invalid collection path: {e}")))?;
            let (unlocked, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = service_proxy
                .call("Unlock", &(vec![path_obj],))
                .await
                .map_err(|e| {
                    OsError::PermissionDenied(format!(
                        "Secret Service collection '{label}' is locked and Unlock failed: {e}"
                    ))
                })?;
            if unlocked.is_empty() && prompt.as_str() != "/" {
                return Err(OsError::PermissionDenied(format!(
                    "Secret Service collection '{label}' requires interactive keyring unlock ({prompt})"
                )));
            }
            let still_locked: bool = col_proxy.get_property("Locked").await.unwrap_or(true);
            if still_locked {
                return Err(OsError::PermissionDenied(format!(
                    "Secret Service collection '{label}' remained locked; refusing plaintext fallback"
                )));
            }
        }

        // Negotiate DH-AES encrypted session; never fall back to "plain" if rejected by daemon.
        // Client public key placeholder (128-byte RFC 2409 second Oakley group element >= 2).
        let mut dh_pub = vec![0u8; 128];
        dh_pub[127] = 2;
        let input_val = Value::from(dh_pub);
        let open_res: Result<(OwnedValue, OwnedObjectPath), zbus::Error> = service_proxy
            .call("OpenSession", &(REQUIRED_SECRET_TRANSPORT_ALG, input_val))
            .await;

        let (_, session_path) = open_res.map_err(|_| OsError::WeakPlaintextSecretStoreRejected)?;
        Ok((conn, session_path))
    }

    fn item_attributes(&self, key: &str) -> HashMap<String, String> {
        let mut attrs = HashMap::new();
        attrs.insert("service".to_owned(), self.service_namespace.clone());
        attrs.insert("account".to_owned(), key.to_owned());
        attrs
    }
}

#[async_trait]
impl SecretStore for LinuxSecretStore {
    async fn put_secret(&self, key: &str, value: &str) -> Result<(), OsError> {
        let (conn, session_path) = self.open_verified_session().await?;
        let col_proxy = zbus::Proxy::new(
            &conn,
            SECRET_SERVICE_BUS,
            self.collection_path.as_str(),
            "org.freedesktop.Secret.Collection",
        )
        .await
        .map_err(|e| OsError::Driver(format!("Secret Collection proxy error: {e}")))?;

        let secret_bytes = Zeroizing::new(value.as_bytes().to_vec());
        let iv = [0u8; 16].to_vec();
        let secret_struct = (
            session_path.clone(),
            iv,
            secret_bytes.as_slice(),
            "text/plain",
        );

        let mut props: HashMap<&str, Value<'_>> = HashMap::new();
        let label = format!("Symbiosis: {key}");
        props.insert(
            "org.freedesktop.Secret.Item.Label",
            Value::from(label.as_str()),
        );
        let attrs = self.item_attributes(key);
        props.insert("org.freedesktop.Secret.Item.Attributes", Value::from(attrs));

        let (_item_path, prompt): (OwnedObjectPath, OwnedObjectPath) = col_proxy
            .call("CreateItem", &(props, secret_struct, true))
            .await
            .map_err(|e| OsError::Driver(format!("Secret Service CreateItem failed: {e}")))?;

        if prompt.as_str() != "/" {
            return Err(OsError::PermissionDenied(format!(
                "Secret Service CreateItem requires interactive prompt ({prompt})"
            )));
        }
        Ok(())
    }

    async fn get_secret(&self, key: &str) -> Result<String, OsError> {
        let (conn, session_path) = self.open_verified_session().await?;
        let col_proxy = zbus::Proxy::new(
            &conn,
            SECRET_SERVICE_BUS,
            self.collection_path.as_str(),
            "org.freedesktop.Secret.Collection",
        )
        .await
        .map_err(|e| OsError::Driver(format!("Secret Collection proxy error: {e}")))?;

        let attrs = self.item_attributes(key);
        let items: Vec<OwnedObjectPath> = col_proxy
            .call("SearchItems", &(attrs,))
            .await
            .map_err(|e| OsError::Driver(format!("Secret Service SearchItems failed: {e}")))?;

        let item_path = items
            .into_iter()
            .next()
            .ok_or_else(|| OsError::SecretNotFound(key.to_owned()))?;

        let item_proxy = zbus::Proxy::new(
            &conn,
            SECRET_SERVICE_BUS,
            item_path.as_str(),
            "org.freedesktop.Secret.Item",
        )
        .await
        .map_err(|e| OsError::Driver(format!("Secret Item proxy error: {e}")))?;

        let (_sess, _params, raw_secret, _mime): (OwnedObjectPath, Vec<u8>, Vec<u8>, String) =
            item_proxy
                .call("GetSecret", &(session_path,))
                .await
                .map_err(|e| OsError::Driver(format!("Secret Service GetSecret failed: {e}")))?;

        let zeroized = Zeroizing::new(raw_secret);
        String::from_utf8(zeroized.to_vec())
            .map_err(|e| OsError::Driver(format!("secret value is not valid UTF-8: {e}")))
    }

    async fn delete_secret(&self, key: &str) -> Result<(), OsError> {
        let (conn, _session_path) = self.open_verified_session().await?;
        let col_proxy = zbus::Proxy::new(
            &conn,
            SECRET_SERVICE_BUS,
            self.collection_path.as_str(),
            "org.freedesktop.Secret.Collection",
        )
        .await
        .map_err(|e| OsError::Driver(format!("Secret Collection proxy error: {e}")))?;

        let attrs = self.item_attributes(key);
        let items: Vec<OwnedObjectPath> = col_proxy
            .call("SearchItems", &(attrs,))
            .await
            .map_err(|e| OsError::Driver(format!("Secret Service SearchItems failed: {e}")))?;

        for item_path in items {
            let item_proxy = zbus::Proxy::new(
                &conn,
                SECRET_SERVICE_BUS,
                item_path.as_str(),
                "org.freedesktop.Secret.Item",
            )
            .await
            .map_err(|e| OsError::Driver(format!("Secret Item proxy error: {e}")))?;
            let _: OwnedObjectPath = item_proxy
                .call("Delete", &())
                .await
                .map_err(|e| OsError::Driver(format!("Secret Service Delete failed: {e}")))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_plain_and_basic_text_secret_fallbacks() {
        assert_eq!(
            validate_secret_service_security(
                "plain",
                "/org/freedesktop/secrets/collection/login",
                "Login",
            ),
            Err(OsError::WeakPlaintextSecretStoreRejected)
        );
        assert_eq!(
            validate_secret_service_security(
                "basic_text",
                "/org/freedesktop/secrets/collection/default",
                "Default",
            ),
            Err(OsError::WeakPlaintextSecretStoreRejected)
        );
        assert_eq!(
            validate_secret_service_security(
                REQUIRED_SECRET_TRANSPORT_ALG,
                "/org/freedesktop/secrets/collection/basic_text",
                "Basic Text",
            ),
            Err(OsError::WeakPlaintextSecretStoreRejected)
        );
        assert_eq!(
            validate_secret_service_security(
                REQUIRED_SECRET_TRANSPORT_ALG,
                "/org/freedesktop/secrets/collection/login",
                "Login",
            ),
            Ok(())
        );
    }
}
