//! macOS Keychain Services [`SecretStore`] storing strictly non-synced local keychain items
//! (`kSecAttrSynchronizable = kCFBooleanFalse`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`),
//! offloaded via `tokio::task::spawn_blocking` with zero unzeroized copies.

use std::ffi::c_void;
use std::ptr;

use async_trait::async_trait;
use zeroize::{Zeroize, Zeroizing};

use crate::macos::ffi::{
    CFDataCreate, CFDataGetBytePtr, CFDataGetLength, CFDataGetTypeID, CFDictionaryCreateMutable,
    CFDictionarySetValue, CFGetTypeID, CFTypeRef, ERR_SEC_DUPLICATE_ITEM, ERR_SEC_ITEM_NOT_FOUND,
    ERR_SEC_SUCCESS, OwnedCf, SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
    cf_string, kCFBooleanFalse, kCFBooleanTrue, kCFTypeDictionaryKeyCallBacks,
    kCFTypeDictionaryValueCallBacks, kSecAttrAccessible,
    kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, kSecAttrAccount, kSecAttrService,
    kSecAttrSynchronizable, kSecClass, kSecClassGenericPassword, kSecMatchLimit, kSecMatchLimitOne,
    kSecReturnData, kSecValueData,
};
use crate::{OsError, SecretStore};

/// Non-synced local macOS Keychain [`SecretStore`].
#[derive(Debug, Clone)]
pub struct MacOsSecretStore {
    service: String,
}

impl Default for MacOsSecretStore {
    fn default() -> Self {
        Self::new("dev.symbiosis.secrets")
    }
}

impl MacOsSecretStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    #[allow(unsafe_code)]
    fn build_base_query(&self, key: &str) -> Result<(OwnedCf, OwnedCf, OwnedCf), OsError> {
        let service_cf = cf_string(&self.service)
            .ok_or_else(|| OsError::Driver("failed allocating CFString for service".to_owned()))?;
        let account_cf = cf_string(key)
            .ok_or_else(|| OsError::Driver("failed allocating CFString for key".to_owned()))?;

        // SAFETY: Creates a mutable CoreFoundation dictionary with standard CFType callbacks.
        let dict_ptr = unsafe {
            CFDictionaryCreateMutable(
                ptr::null(),
                8,
                ptr::addr_of!(kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                ptr::addr_of!(kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
            )
        };
        let dict = OwnedCf::new(dict_ptr.cast_const())
            .ok_or_else(|| OsError::Driver("CFDictionaryCreateMutable returned null".to_owned()))?;

        // SAFETY: Populates valid CFString/CFBoolean keys/values; `kSecAttrSynchronizable = false`
        // prevents iCloud Keychain sync.
        unsafe {
            CFDictionarySetValue(dict_ptr, kSecClass, kSecClassGenericPassword);
            CFDictionarySetValue(dict_ptr, kSecAttrService, service_cf.as_ptr());
            CFDictionarySetValue(dict_ptr, kSecAttrAccount, account_cf.as_ptr());
            CFDictionarySetValue(dict_ptr, kSecAttrSynchronizable, kCFBooleanFalse);
        }
        Ok((dict, service_cf, account_cf))
    }

    #[allow(unsafe_code)]
    fn put_secret_sync(&self, key: &str, value: &str) -> Result<(), OsError> {
        let (query, _s, _a) = self.build_base_query(key)?;
        let secret_bytes = Zeroizing::new(value.as_bytes().to_vec());
        let len = isize::try_from(secret_bytes.len())
            .map_err(|_| OsError::Driver("secret exceeds isize".to_owned()))?;

        // SAFETY: Creates owned CFData copy of secret bytes and inserts or updates local Keychain item.
        unsafe {
            let data = OwnedCf::new(CFDataCreate(ptr::null(), secret_bytes.as_ptr(), len))
                .ok_or_else(|| OsError::Driver("CFDataCreate returned null".to_owned()))?;
            let query_mut = query.as_ptr().cast_mut();
            CFDictionarySetValue(query_mut, kSecValueData, data.as_ptr());
            CFDictionarySetValue(
                query_mut,
                kSecAttrAccessible,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            );

            let status = SecItemAdd(query.as_ptr(), ptr::null_mut());
            if status == ERR_SEC_SUCCESS {
                return Ok(());
            }
            if status == ERR_SEC_DUPLICATE_ITEM {
                let (find_query, _s2, _a2) = self.build_base_query(key)?;
                let update_ptr = CFDictionaryCreateMutable(
                    ptr::null(),
                    2,
                    ptr::addr_of!(kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                    ptr::addr_of!(kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
                );
                let update = OwnedCf::new(update_ptr.cast_const()).ok_or_else(|| {
                    OsError::Driver("CFDictionaryCreateMutable(update) returned null".to_owned())
                })?;
                CFDictionarySetValue(update_ptr, kSecValueData, data.as_ptr());
                let upd_status = SecItemUpdate(find_query.as_ptr(), update.as_ptr());
                if upd_status == ERR_SEC_SUCCESS {
                    return Ok(());
                }
                return Err(OsError::Driver(format!(
                    "Keychain SecItemUpdate failed (OSStatus={upd_status})"
                )));
            }
            Err(OsError::Driver(format!(
                "Keychain SecItemAdd failed (OSStatus={status})"
            )))
        }
    }

    #[allow(unsafe_code)]
    fn get_secret_sync(&self, key: &str) -> Result<String, OsError> {
        let (query, _s, _a) = self.build_base_query(key)?;
        // SAFETY: Queries local Keychain for a single matching generic password data payload.
        unsafe {
            let query_mut = query.as_ptr().cast_mut();
            CFDictionarySetValue(query_mut, kSecReturnData, kCFBooleanTrue);
            CFDictionarySetValue(query_mut, kSecMatchLimit, kSecMatchLimitOne);

            let mut out: CFTypeRef = ptr::null();
            let status = SecItemCopyMatching(query.as_ptr(), &raw mut out);
            if status == ERR_SEC_ITEM_NOT_FOUND {
                return Err(OsError::SecretNotFound(key.to_owned()));
            }
            if status != ERR_SEC_SUCCESS {
                return Err(OsError::Driver(format!(
                    "Keychain SecItemCopyMatching failed (OSStatus={status})"
                )));
            }
            let data = OwnedCf::new(out).ok_or_else(|| OsError::SecretNotFound(key.to_owned()))?;
            if CFGetTypeID(data.as_ptr()) != CFDataGetTypeID() {
                return Err(OsError::Driver(
                    "Keychain returned non-CFData payload".to_owned(),
                ));
            }
            let len = usize::try_from(CFDataGetLength(data.as_ptr())).unwrap_or(0);
            let ptr_bytes = CFDataGetBytePtr(data.as_ptr());
            let mut bytes = if ptr_bytes.is_null() || len == 0 {
                Zeroizing::new(Vec::new())
            } else {
                Zeroizing::new(std::slice::from_raw_parts(ptr_bytes, len).to_vec())
            };
            // Consume buffer without allocating an extra unzeroized `to_vec()` copy.
            let raw = std::mem::take(&mut *bytes);
            String::from_utf8(raw).map_err(|err| {
                let msg = format!("Keychain secret is not UTF-8: {}", err.utf8_error());
                let mut leaked = err.into_bytes();
                leaked.zeroize();
                OsError::Driver(msg)
            })
        }
    }

    #[allow(unsafe_code)]
    fn delete_secret_sync(&self, key: &str) -> Result<(), OsError> {
        let (query, _s, _a) = self.build_base_query(key)?;
        // SAFETY: Deletes matching local Keychain item; `errSecItemNotFound` is idempotent success.
        let status = unsafe { SecItemDelete(query.as_ptr()) };
        if status == ERR_SEC_SUCCESS || status == ERR_SEC_ITEM_NOT_FOUND {
            Ok(())
        } else {
            Err(OsError::Driver(format!(
                "Keychain SecItemDelete failed (OSStatus={status})"
            )))
        }
    }
}

#[async_trait]
impl SecretStore for MacOsSecretStore {
    async fn put_secret(&self, key: &str, value: &str) -> Result<(), OsError> {
        let this = self.clone();
        let key = key.to_owned();
        let value = Zeroizing::new(value.to_owned());
        tokio::task::spawn_blocking(move || this.put_secret_sync(&key, &value))
            .await
            .map_err(|e| OsError::Driver(format!("Keychain put_secret task panicked: {e}")))?
    }

    async fn get_secret(&self, key: &str) -> Result<String, OsError> {
        let this = self.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || this.get_secret_sync(&key))
            .await
            .map_err(|e| OsError::Driver(format!("Keychain get_secret task panicked: {e}")))?
    }

    async fn delete_secret(&self, key: &str) -> Result<(), OsError> {
        let this = self.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || this.delete_secret_sync(&key))
            .await
            .map_err(|e| OsError::Driver(format!("Keychain delete_secret task panicked: {e}")))?
    }
}
