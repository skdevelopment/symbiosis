//! Windows Credential Manager + DPAPI [`SecretStore`].
//!
//! Protects secret payloads with user-scoped DPAPI (`CryptProtectData` with
//! `CRYPTPROTECT_UI_FORBIDDEN`) and persists them locally in Windows Credential Manager
//! (`CRED_TYPE_GENERIC`, `CRED_PERSIST_LOCAL_MACHINE`), zeroizing plaintext buffers with
//! volatile `Zeroize` before `LocalFree` and avoiding extra unzeroized heap copies.

#![allow(unsafe_code)]

use std::ptr;

use async_trait::async_trait;
use windows::Win32::Foundation::{ERROR_NOT_FOUND, HLOCAL, LocalFree};
use windows::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::core::{PCWSTR, PWSTR};
use zeroize::{Zeroize, Zeroizing};

use crate::{OsError, SecretStore};

/// Local DPAPI-encrypted Windows Credential Manager [`SecretStore`].
#[derive(Debug, Clone)]
pub struct WindowsSecretStore {
    prefix: String,
}

impl Default for WindowsSecretStore {
    fn default() -> Self {
        Self::new("Symbiosis:")
    }
}

impl WindowsSecretStore {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
        }
    }

    fn target_utf16(&self, key: &str) -> Vec<u16> {
        format!("{}{key}", self.prefix)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    }

    fn put_secret_sync(&self, key: &str, value: &str) -> Result<(), OsError> {
        let mut target = self.target_utf16(key);
        let mut protected = dpapi_protect(value.as_bytes())?;
        let cred = CREDENTIALW {
            Type: CRED_TYPE_GENERIC,
            TargetName: PWSTR(target.as_mut_ptr()),
            CredentialBlobSize: u32::try_from(protected.len())
                .map_err(|_| OsError::Driver("DPAPI credential blob exceeds u32".to_owned()))?,
            CredentialBlob: protected.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            ..Default::default()
        };
        // SAFETY: `target` and `protected` outlive the synchronous `CredWriteW` call.
        unsafe {
            CredWriteW(&raw const cred, 0)
                .map_err(|e| OsError::Driver(format!("CredWriteW failed: {e}")))
        }
    }

    fn get_secret_sync(&self, key: &str) -> Result<String, OsError> {
        let target = self.target_utf16(key);
        let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();
        // SAFETY: Reads credential pointer, copies encrypted blob, and frees via `CredFree`.
        let encrypted = unsafe {
            if let Err(err) = CredReadW(
                PCWSTR(target.as_ptr()),
                CRED_TYPE_GENERIC,
                0,
                &raw mut cred_ptr,
            ) {
                if err.code() == ERROR_NOT_FOUND.to_hresult() {
                    return Err(OsError::SecretNotFound(key.to_owned()));
                }
                return Err(OsError::Driver(format!("CredReadW failed: {err}")));
            }
            let blob = if cred_ptr.is_null() {
                Vec::new()
            } else {
                let cred = &*cred_ptr;
                if cred.CredentialBlob.is_null() || cred.CredentialBlobSize == 0 {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(
                        cred.CredentialBlob,
                        cred.CredentialBlobSize as usize,
                    )
                    .to_vec()
                }
            };
            if !cred_ptr.is_null() {
                CredFree(cred_ptr.cast());
            }
            blob
        };

        let mut plain = dpapi_unprotect(&encrypted)?;
        let raw = std::mem::take(&mut *plain);
        String::from_utf8(raw).map_err(|err| {
            let msg = format!(
                "Credential Manager secret is not UTF-8: {}",
                err.utf8_error()
            );
            let mut leaked = err.into_bytes();
            leaked.zeroize();
            OsError::Driver(msg)
        })
    }

    fn delete_secret_sync(&self, key: &str) -> Result<(), OsError> {
        let target = self.target_utf16(key);
        // SAFETY: Deletes generic credential; `ERROR_NOT_FOUND` is idempotent success.
        unsafe {
            match CredDeleteW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, 0) {
                Ok(()) => Ok(()),
                Err(err) if err.code() == ERROR_NOT_FOUND.to_hresult() => Ok(()),
                Err(err) => Err(OsError::Driver(format!("CredDeleteW failed: {err}"))),
            }
        }
    }
}

fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, OsError> {
    let mut plain_copy = Zeroizing::new(plaintext.to_vec());
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain_copy.len())
            .map_err(|_| OsError::Driver("secret exceeds u32 size".to_owned()))?,
        pbData: plain_copy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &raw const in_blob,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
        .map_err(|e| OsError::Driver(format!("DPAPI CryptProtectData failed: {e}")))?;

        let protected = if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
        };
        let _ = LocalFree(HLOCAL(out_blob.pbData.cast()));
        Ok(protected)
    }
}

fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, OsError> {
    let mut cipher_copy = ciphertext.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(cipher_copy.len())
            .map_err(|_| OsError::Driver("ciphertext exceeds u32 size".to_owned()))?,
        pbData: cipher_copy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(
            &raw const in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
        .map_err(|e| OsError::Driver(format!("DPAPI CryptUnprotectData failed: {e}")))?;

        let plain = if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            Zeroizing::new(Vec::new())
        } else {
            Zeroizing::new(
                std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec(),
            )
        };
        if !out_blob.pbData.is_null() && out_blob.cbData > 0 {
            // Volatile zeroize (cannot be elided by LLVM as a dead store before LocalFree).
            let raw_slice =
                std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            raw_slice.zeroize();
        }
        let _ = LocalFree(HLOCAL(out_blob.pbData.cast()));
        Ok(plain)
    }
}

#[async_trait]
impl SecretStore for WindowsSecretStore {
    async fn put_secret(&self, key: &str, value: &str) -> Result<(), OsError> {
        let this = self.clone();
        let key = key.to_owned();
        let value = Zeroizing::new(value.to_owned());
        tokio::task::spawn_blocking(move || this.put_secret_sync(&key, &value))
            .await
            .map_err(|e| OsError::Driver(format!("DPAPI put_secret task panicked: {e}")))?
    }

    async fn get_secret(&self, key: &str) -> Result<String, OsError> {
        let this = self.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || this.get_secret_sync(&key))
            .await
            .map_err(|e| OsError::Driver(format!("DPAPI get_secret task panicked: {e}")))?
    }

    async fn delete_secret(&self, key: &str) -> Result<(), OsError> {
        let this = self.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || this.delete_secret_sync(&key))
            .await
            .map_err(|e| OsError::Driver(format!("DPAPI delete_secret task panicked: {e}")))?
    }
}
