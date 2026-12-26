//! Linux Secret Service (`org.freedesktop.secrets`) [`SecretStore`] client.
//!
//! Security invariant (OWASP ASI03): **explicitly rejects** weak plaintext / `plain` / `basic_text`
//! transport or unencrypted fallback collections. Implements genuine RFC 2409 Group 2 (1024-bit)
//! ephemeral Diffie-Hellman key agreement + HKDF-SHA256 + AES-128-CBC-PKCS7 with a fresh random
//! 16-byte IV per secret, and closes every D-Bus Secret Service session deterministically.

use std::collections::HashMap;

use aes::Aes128;
use async_trait::async_trait;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use num_bigint::BigUint;
use sha2::Sha256;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::{OsError, SecretStore};

/// Secret Service D-Bus destination.
const SECRET_SERVICE_BUS: &str = "org.freedesktop.secrets";
/// Secret Service root object path.
const SECRET_SERVICE_PATH: &str = "/org/freedesktop/secrets";
/// Default Secret Service collection alias path.
const DEFAULT_COLLECTION_PATH: &str = "/org/freedesktop/secrets/aliases/default";
/// Required DH-AES encrypted transport algorithm for Secret Service `OpenSession`.
pub const REQUIRED_SECRET_TRANSPORT_ALG: &str = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

/// RFC 2409 Second Oakley Group (1024-bit MODP) modulus size in bytes.
const DH_GROUP2_BYTES: usize = 128;

/// RFC 2409 Section 6.2 Second Oakley Group 1024-bit prime (`big-endian u32` limbs).
const RFC2409_GROUP2_PRIME_WORDS: [u32; 32] = [
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0xC90F_DAA2,
    0x2168_C234,
    0xC4C6_628B,
    0x80DC_1CD1,
    0x2902_4E08,
    0x8A67_CC74,
    0x020B_BEA6,
    0x3B13_9B22,
    0x514A_0879,
    0x8E34_04DD,
    0xEF95_19B3,
    0xCD3A_431B,
    0x302B_0A6D,
    0xF25F_1437,
    0x4FE1_356D,
    0x6D51_C245,
    0xE485_B576,
    0x625E_7EC6,
    0xF44C_42E9,
    0xA637_ED6B,
    0x0BFF_5CB6,
    0xF406_B7ED,
    0xEE38_6BFB,
    0x5A89_9FA5,
    0xAE9F_2411,
    0x7C4B_1FE6,
    0x4928_6651,
    0xECE6_5381,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
];

fn dh_group2_prime() -> BigUint {
    let mut bytes = [0u8; DH_GROUP2_BYTES];
    for (idx, word) in RFC2409_GROUP2_PRIME_WORDS.iter().enumerate() {
        bytes[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    BigUint::from_bytes_be(&bytes)
}

fn to_fixed_128_be(n: &BigUint) -> [u8; DH_GROUP2_BYTES] {
    let mut out = [0u8; DH_GROUP2_BYTES];
    let raw = n.to_bytes_be();
    if raw.len() >= DH_GROUP2_BYTES {
        out.copy_from_slice(&raw[raw.len() - DH_GROUP2_BYTES..]);
    } else {
        out[DH_GROUP2_BYTES - raw.len()..].copy_from_slice(&raw);
    }
    out
}

/// Ephemeral RFC 2409 Group 2 Diffie-Hellman keypair.
pub struct DhKeypair {
    private_bytes: Zeroizing<[u8; DH_GROUP2_BYTES]>,
    public_bytes: Vec<u8>,
}

impl DhKeypair {
    /// Generates a fresh cryptographically random ephemeral DH keypair using OS entropy.
    pub fn generate() -> Result<Self, OsError> {
        let mut priv_bytes = Zeroizing::new([0u8; DH_GROUP2_BYTES]);
        getrandom::fill(&mut *priv_bytes)
            .map_err(|e| OsError::Driver(format!("CSPRNG failed generating DH keypair: {e}")))?;
        // Ensure private exponent is in `[2, p - 2]` by clearing top bit and setting low bits.
        priv_bytes[0] &= 0x7F;
        priv_bytes[0] |= 0x40;
        priv_bytes[DH_GROUP2_BYTES - 1] |= 0x03;

        let p = dh_group2_prime();
        let g = BigUint::from(2u8);
        let x = BigUint::from_bytes_be(&*priv_bytes);
        let pub_int = g.modpow(&x, &p);
        let public_bytes = pub_int.to_bytes_be();

        Ok(Self {
            private_bytes: priv_bytes,
            public_bytes,
        })
    }

    /// Big-endian unsigned public key bytes (`g^x mod p`).
    pub fn public_bytes(&self) -> &[u8] {
        &self.public_bytes
    }

    /// Derives the 16-byte AES-128 session key via RFC 2409 Group 2 DH + HKDF-SHA256
    /// per the Freedesktop Secret Service `dh-ietf1024-sha256-aes128-cbc-pkcs7` specification.
    pub fn derive_aes128_key(&self, peer_public_be: &[u8]) -> Result<Zeroizing<[u8; 16]>, OsError> {
        if peer_public_be.is_empty() || peer_public_be.len() > DH_GROUP2_BYTES {
            return Err(OsError::WeakPlaintextSecretStoreRejected);
        }
        let p = dh_group2_prime();
        let peer_pub = BigUint::from_bytes_be(peer_public_be);
        let one = BigUint::from(1u8);
        let p_minus_one = &p - &one;
        if peer_pub <= one || peer_pub >= p_minus_one {
            return Err(OsError::WeakPlaintextSecretStoreRejected);
        }

        let x = BigUint::from_bytes_be(&*self.private_bytes);
        let shared = peer_pub.modpow(&x, &p);
        let shared_padded = Zeroizing::new(to_fixed_128_be(&shared));

        // Freedesktop Secret Service spec: HKDF-SHA256 with NULL salt (32 zero bytes) and empty info.
        let hk = Hkdf::<Sha256>::new(None, &*shared_padded);
        let mut aes_key = Zeroizing::new([0u8; 16]);
        hk.expand(&[], &mut *aes_key)
            .map_err(|_| OsError::Driver("HKDF-SHA256 expansion failed".to_owned()))?;
        Ok(aes_key)
    }
}

/// Encrypts `plaintext` with AES-128-CBC + PKCS#7 padding using a fresh random 16-byte IV.
pub fn aes128_cbc_pkcs7_encrypt(
    key: &[u8; 16],
    plaintext: &[u8],
) -> Result<([u8; 16], Vec<u8>), OsError> {
    let mut iv = [0u8; 16];
    getrandom::fill(&mut iv)
        .map_err(|e| OsError::Driver(format!("CSPRNG failed generating AES IV: {e}")))?;
    let encryptor = cbc::Encryptor::<Aes128>::new(key.into(), (&iv).into());
    let ciphertext = encryptor.encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    Ok((iv, ciphertext))
}

/// Decrypts `ciphertext` with AES-128-CBC + PKCS#7 unpadding into a zeroizing buffer.
pub fn aes128_cbc_pkcs7_decrypt(
    key: &[u8; 16],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OsError> {
    let iv_arr: &[u8; 16] = iv.try_into().map_err(|_| {
        OsError::Driver(format!(
            "invalid Secret Service AES-128-CBC IV length: expected 16 bytes, got {}",
            iv.len()
        ))
    })?;
    let decryptor = cbc::Decryptor::<Aes128>::new(key.into(), iv_arr.into());
    let plain = decryptor
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| {
            OsError::Driver(
                "Secret Service AES-128-CBC-PKCS7 decryption failed (invalid padding or key)"
                    .to_owned(),
            )
        })?;
    Ok(Zeroizing::new(plain))
}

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

/// Active encrypted Secret Service D-Bus session holding the derived AES-128 session key.
struct EncryptedSecretSession {
    conn: zbus::Connection,
    session_path: OwnedObjectPath,
    aes_key: Zeroizing<[u8; 16]>,
}

impl EncryptedSecretSession {
    /// Explicitly closes `org.freedesktop.Secret.Session` on the D-Bus daemon.
    async fn close(self) {
        if let Ok(sess_proxy) = zbus::Proxy::new(
            &self.conn,
            SECRET_SERVICE_BUS,
            self.session_path.as_str(),
            "org.freedesktop.Secret.Session",
        )
        .await
        {
            let _ = sess_proxy.call::<_, _, ()>("Close", &()).await;
        }
    }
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

    /// Opens an authenticated, DH-AES encrypted Secret Service session and verifies the default
    /// collection is encrypted and unlocked. Rejects weak plaintext / `basic_text` fallbacks.
    #[allow(clippy::too_many_lines)]
    async fn open_verified_session(&self) -> Result<EncryptedSecretSession, OsError> {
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

        // Negotiate genuine RFC 2409 Group 2 ephemeral DH-AES session; strictly forbid "plain".
        let keypair = DhKeypair::generate()?;
        let input_val = Value::from(keypair.public_bytes().to_vec());
        let open_res: Result<(OwnedValue, OwnedObjectPath), zbus::Error> = service_proxy
            .call("OpenSession", &(REQUIRED_SECRET_TRANSPORT_ALG, input_val))
            .await;

        let (server_output, session_path) =
            open_res.map_err(|_| OsError::WeakPlaintextSecretStoreRejected)?;

        let server_pub: Vec<u8> = if let Ok(bytes) = server_output.try_into() {
            bytes
        } else {
            // Close leaked session before returning error.
            if let Ok(sess_proxy) = zbus::Proxy::new(
                &conn,
                SECRET_SERVICE_BUS,
                session_path.as_str(),
                "org.freedesktop.Secret.Session",
            )
            .await
            {
                let _ = sess_proxy.call::<_, _, ()>("Close", &()).await;
            }
            return Err(OsError::WeakPlaintextSecretStoreRejected);
        };

        let aes_key = match keypair.derive_aes128_key(&server_pub) {
            Ok(key) => key,
            Err(err) => {
                if let Ok(sess_proxy) = zbus::Proxy::new(
                    &conn,
                    SECRET_SERVICE_BUS,
                    session_path.as_str(),
                    "org.freedesktop.Secret.Session",
                )
                .await
                {
                    let _ = sess_proxy.call::<_, _, ()>("Close", &()).await;
                }
                return Err(err);
            }
        };

        Ok(EncryptedSecretSession {
            conn,
            session_path,
            aes_key,
        })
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
        let session = self.open_verified_session().await?;
        let res = async {
            let col_proxy = zbus::Proxy::new(
                &session.conn,
                SECRET_SERVICE_BUS,
                self.collection_path.as_str(),
                "org.freedesktop.Secret.Collection",
            )
            .await
            .map_err(|e| OsError::Driver(format!("Secret Collection proxy error: {e}")))?;

            let (iv, ciphertext) = aes128_cbc_pkcs7_encrypt(&session.aes_key, value.as_bytes())?;
            let secret_struct = (
                session.session_path.clone(),
                iv.to_vec(),
                ciphertext,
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
        .await;

        session.close().await;
        res
    }

    async fn get_secret(&self, key: &str) -> Result<String, OsError> {
        let session = self.open_verified_session().await?;
        let res = async {
            let col_proxy = zbus::Proxy::new(
                &session.conn,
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
                &session.conn,
                SECRET_SERVICE_BUS,
                item_path.as_str(),
                "org.freedesktop.Secret.Item",
            )
            .await
            .map_err(|e| OsError::Driver(format!("Secret Item proxy error: {e}")))?;

            let (_sess, params, ciphertext, _mime): (OwnedObjectPath, Vec<u8>, Vec<u8>, String) =
                item_proxy
                    .call("GetSecret", &(session.session_path.clone(),))
                    .await
                    .map_err(|e| {
                        OsError::Driver(format!("Secret Service GetSecret failed: {e}"))
                    })?;

            let mut decrypted = aes128_cbc_pkcs7_decrypt(&session.aes_key, &params, &ciphertext)?;
            // Consume decrypted bytes without allocating an extra unzeroized `to_vec()` copy.
            let raw_bytes = std::mem::take(&mut *decrypted);
            String::from_utf8(raw_bytes).map_err(|err| {
                let msg = format!("secret value is not valid UTF-8: {}", err.utf8_error());
                let mut leaked = err.into_bytes();
                leaked.zeroize();
                OsError::Driver(msg)
            })
        }
        .await;

        session.close().await;
        res
    }

    async fn delete_secret(&self, key: &str) -> Result<(), OsError> {
        let session = self.open_verified_session().await?;
        let res = async {
            let col_proxy = zbus::Proxy::new(
                &session.conn,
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
                    &session.conn,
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
        .await;

        session.close().await;
        res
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

    #[test]
    fn rfc2409_dh_hkdf_aes128_cbc_pkcs7_roundtrips_with_random_iv() {
        let client = DhKeypair::generate().expect("client dh");
        let server = DhKeypair::generate().expect("server dh");

        let client_key = client
            .derive_aes128_key(server.public_bytes())
            .expect("client derive");
        let server_key = server
            .derive_aes128_key(client.public_bytes())
            .expect("server derive");
        assert_eq!(*client_key, *server_key);

        let plaintext = b"sk-symbiosis-super-secret-api-key-2026!";
        let (iv1, ct1) = aes128_cbc_pkcs7_encrypt(&client_key, plaintext).expect("enc1");
        let (iv2, ct2) = aes128_cbc_pkcs7_encrypt(&client_key, plaintext).expect("enc2");
        assert_ne!(
            iv1, iv2,
            "each encryption must use a fresh random 16-byte IV"
        );
        assert_ne!(ct1, ct2);
        assert_ne!(ct1.as_slice(), plaintext);

        let dec1 = aes128_cbc_pkcs7_decrypt(&server_key, &iv1, &ct1).expect("dec1");
        let dec2 = aes128_cbc_pkcs7_decrypt(&server_key, &iv2, &ct2).expect("dec2");
        assert_eq!(dec1.as_slice(), plaintext);
        assert_eq!(dec2.as_slice(), plaintext);

        // Reject degenerate peer public keys (0, 1, p-1)
        assert_eq!(
            client.derive_aes128_key(&[0]),
            Err(OsError::WeakPlaintextSecretStoreRejected)
        );
        assert_eq!(
            client.derive_aes128_key(&[1]),
            Err(OsError::WeakPlaintextSecretStoreRejected)
        );
    }
}
