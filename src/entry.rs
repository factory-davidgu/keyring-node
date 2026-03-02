use napi::bindgen_prelude::*;
use napi_derive::napi;

use crate::store;

#[napi]
pub struct Entry {
  inner: keyring_core::Entry,
}

#[napi]
impl Entry {
  #[napi(constructor)]
  /// Create an entry for the given service and username.
  ///
  /// The default credential builder is used.
  pub fn new(service: String, username: String) -> Result<Self> {
    store::ensure_default_store();

    Ok(Self {
      inner: keyring_core::Entry::new(&service, &username)
        .map_err(|e| anyhow::anyhow!("{e}"))?,
    })
  }

  #[napi(factory)]
  /// Create an entry for the given target, service, and username.
  ///
  /// On macOS, target selects the keychain domain (User, System, Common, Dynamic).
  /// On other platforms, target is passed as a store-specific modifier.
  pub fn with_target(target: String, service: String, username: String) -> Result<Self> {
    store::ensure_default_store();

    #[cfg(target_os = "macos")]
    {
      let mut modifiers = std::collections::HashMap::new();
      modifiers.insert("keychain", target.as_str());
      Ok(Self {
        inner: keyring_core::Entry::new_with_modifiers(&service, &username, &modifiers)
          .map_err(|e| anyhow::anyhow!("{e}"))?,
      })
    }

    #[cfg(not(target_os = "macos"))]
    {
      let mut modifiers = std::collections::HashMap::new();
      modifiers.insert("target", target.as_str());
      Ok(Self {
        inner: keyring_core::Entry::new_with_modifiers(&service, &username, &modifiers)
          .map_err(|e| anyhow::anyhow!("{e}"))?,
      })
    }
  }

  #[napi(factory)]
  /// Create an entry for the given service and username with a macOS keychain access group.
  ///
  /// On macOS, this uses the Protected Data keychain (data protection keychain) with
  /// the specified access group, enabling credential sharing between apps signed
  /// with the same Team ID and matching keychain-access-groups entitlement.
  ///
  /// On other platforms, the access group is ignored and the default store is used.
  pub fn with_access_group(
    service: String,
    username: String,
    access_group: String,
  ) -> Result<Self> {
    Ok(Self {
      inner: store::build_entry_with_access_group(&service, &username, &access_group)?,
    })
  }

  #[napi]
  /// Set the password for this entry.
  ///
  /// Can return an [Ambiguous](Error::Ambiguous) error
  /// if there is more than one platform credential
  /// that matches this entry.  This can only happen
  /// on some platforms, and then only if a third-party
  /// application wrote the ambiguous credential.
  pub fn set_password(&self, password: String) -> Result<()> {
    self
      .inner
      .set_password(&password)
      .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
  }

  #[napi]
  /// Set the secret for this entry.
  ///
  /// Can return an [Ambiguous](Error::Ambiguous) error
  /// if there is more than one platform credential
  /// that matches this entry.  This can only happen
  /// on some platforms, and then only if a third-party
  /// application wrote the ambiguous credential.
  pub fn set_secret(&self, secret: &[u8]) -> Result<()> {
    self.inner.set_secret(secret).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
  }

  #[napi]
  /// Retrieve the password saved for this entry.
  ///
  /// Returns a [NoEntry](Error::NoEntry) error if there isn't one.
  ///
  /// Can return an [Ambiguous](Error::Ambiguous) error
  /// if there is more than one platform credential
  /// that matches this entry.  This can only happen
  /// on some platforms, and then only if a third-party
  /// application wrote the ambiguous credential.
  pub fn get_password(&self) -> Option<String> {
    self.inner.get_password().ok()
  }

  #[napi]
  /// Retrieve the secret saved for this entry.
  ///
  /// Returns a [NoEntry](Error::NoEntry) error if there isn't one.
  ///
  /// Can return an [Ambiguous](Error::Ambiguous) error
  /// if there is more than one platform credential
  /// that matches this entry.  This can only happen
  /// on some platforms, and then only if a third-party
  /// application wrote the ambiguous credential.
  pub fn get_secret(&self) -> Option<Vec<u8>> {
    self.inner.get_secret().ok()
  }

  #[napi]
  /// Delete the underlying credential for this entry.
  ///
  /// Returns a [NoEntry](Error::NoEntry) error if there isn't one.
  ///
  /// Can return an [Ambiguous](Error::Ambiguous) error
  /// if there is more than one platform credential
  /// that matches this entry.  This can only happen
  /// on some platforms, and then only if a third-party
  /// application wrote the ambiguous credential.
  ///
  /// Note: This does _not_ affect the lifetime of the [Entry]
  /// structure, which is controlled by Rust.  It only
  /// affects the underlying credential store.
  pub fn delete_credential(&self) -> bool {
    self.inner.delete_credential().is_ok()
  }

  #[napi]
  /// Alias for `deleteCredential`
  pub fn delete_password(&self) -> bool {
    self.delete_credential()
  }
}

#[napi(object)]
pub struct Credential {
  pub account: String,
  pub password: String,
}

pub struct FindCredentials {
  service: String,
  target: Option<String>,
}

#[napi]
impl Task for FindCredentials {
  type Output = Vec<Credential>;
  type JsValue = Vec<Credential>;

  #[inline]
  fn compute(&mut self) -> Result<Self::Output> {
    Ok(
      find_credentials_(&self.service, self.target.clone())?
        .into_iter()
        .map(|(account, password)| Credential { account, password })
        .collect(),
    )
  }

  fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
    Ok(output)
  }
}

#[napi]
/// find credentials by service name
pub fn find_credentials(service: String, target: Option<String>) -> Result<Vec<Credential>> {
  Ok(
    find_credentials_(&service, target)?
      .into_iter()
      .map(|(account, password)| Credential { account, password })
      .collect(),
  )
}

#[napi]
/// find credentials by service name
pub fn find_credentials_async(
  service: String,
  target: Option<String>,
  signal: Option<AbortSignal>,
) -> AsyncTask<FindCredentials> {
  AsyncTask::with_optional_signal(FindCredentials { service, target }, signal)
}

#[cfg(target_os = "macos")]
fn find_credentials_(
  service: &str,
  _target: Option<String>,
) -> std::result::Result<Vec<(String, String)>, anyhow::Error> {
  use std::{ffi::c_void, ptr};

  use core_foundation::{
    array::CFArray,
    base::{CFGetTypeID, CFRelease, CFType, FromVoid, TCFType},
    boolean::CFBoolean,
    dictionary::CFDictionary,
    string::CFString,
  };
  use security_framework::item::{Reference, SearchResult};
  use security_framework_sys::{
    base::errSecItemNotFound,
    item::{
      kSecAttrAccount, kSecAttrService, kSecClass, kSecClassGenericPassword, kSecMatchLimit,
      kSecMatchLimitAll, kSecReturnAttributes, kSecReturnRef,
    },
    keychain_item::SecItemCopyMatching,
  };

  let mut params = Vec::with_capacity(5);
  let k_service = CFString::new(service);
  params.push((
    unsafe { CFString::wrap_under_get_rule(kSecClass) },
    unsafe { CFType::wrap_under_get_rule(kSecClassGenericPassword.cast()) },
  ));
  params.push((
    unsafe { CFString::wrap_under_get_rule(kSecAttrService) },
    k_service.as_CFType(),
  ));
  params.push((
    unsafe { CFString::wrap_under_get_rule(kSecMatchLimit) },
    unsafe { CFString::wrap_under_get_rule(kSecMatchLimitAll).as_CFType() },
  ));
  params.push((
    unsafe { CFString::wrap_under_get_rule(kSecReturnRef) },
    CFBoolean::true_value().as_CFType(),
  ));
  params.push((
    unsafe { CFString::wrap_under_get_rule(kSecReturnAttributes) },
    CFBoolean::true_value().as_CFType(),
  ));
  let params = CFDictionary::from_CFType_pairs(&params);

  let mut ret = ptr::null();
  if let Err(err) = cvt(unsafe { SecItemCopyMatching(params.as_concrete_TypeRef(), &mut ret) }) {
    if err.code() == errSecItemNotFound {
      return Ok(vec![]);
    }
    return Err(anyhow::Error::from(err));
  };
  if ret.is_null() {
    return Ok(vec![]);
  }
  let type_id = unsafe { CFGetTypeID(ret) };

  let mut items = vec![];

  if type_id == CFArray::<CFType>::type_id() {
    let array: CFArray<CFType> = unsafe { CFArray::wrap_under_create_rule(ret as *mut _) };
    items.extend(
      array
        .iter()
        .map(|item| unsafe { get_item(item.as_CFTypeRef()) }),
    );
  } else {
    items.push(unsafe { get_item(ret) });
    unsafe { CFRelease(ret) };
  }
  let found = items
    .iter()
    .filter_map(|item| {
      match item {
        SearchResult::Ref(Reference::KeychainItem(keychain)) => {
          let dict: CFDictionary<CFString, *const c_void> =
            unsafe { CFDictionary::wrap_under_get_rule(keychain.as_CFTypeRef().cast()) };
          if let Some(account) = dict.find(unsafe { kSecAttrAccount }) {
            let account = unsafe { CFString::from_void(*account) };
            let account = account.to_string();
            if let Ok(password) =
              security_framework::passwords::get_generic_password(service, &account)
            {
              return Some((account.to_string(), unsafe {
                String::from_utf8_unchecked(password)
              }));
            }
          }
        }
        SearchResult::Dict(dict) => {
          if let Some(account) = dict.find(unsafe { kSecAttrAccount }.cast()) {
            let account = unsafe { CFString::from_void(*account) };
            let account = account.to_string();
            if let Ok(password) =
              security_framework::passwords::get_generic_password(service, &account)
            {
              return Some((account.to_string(), unsafe {
                String::from_utf8_unchecked(password)
              }));
            }
          }
        }
        _ => {}
      };
      None
    })
    .collect::<Vec<(String, String)>>();
  Ok(found)
}

#[cfg(target_os = "macos")]
unsafe fn get_item(
  item: core_foundation::base::CFTypeRef,
) -> security_framework::item::SearchResult {
  use core_foundation::{
    base::{CFGetTypeID, TCFType},
    data::CFData,
    dictionary::CFDictionary,
  };
  use security_framework::os::macos::keychain_item::SecKeychainItem;
  use security_framework::{
    certificate::SecCertificate,
    identity::SecIdentity,
    item::{Reference, SearchResult},
    key::SecKey,
  };

  let type_id = unsafe { CFGetTypeID(item) };

  if type_id == CFData::type_id() {
    let data = unsafe { CFData::wrap_under_get_rule(item as *mut _) };
    let mut buf = Vec::new();
    buf.extend_from_slice(data.bytes());
    return SearchResult::Data(buf);
  }

  if type_id == CFDictionary::<*const u8, *const u8>::type_id() {
    return SearchResult::Dict(unsafe { CFDictionary::wrap_under_get_rule(item as *mut _) });
  }

  if type_id == SecKeychainItem::type_id() {
    return SearchResult::Ref(Reference::KeychainItem(unsafe {
      SecKeychainItem::wrap_under_get_rule(item as *mut _)
    }));
  }

  let reference = if type_id == SecCertificate::type_id() {
    Reference::Certificate(unsafe { SecCertificate::wrap_under_get_rule(item as *mut _) })
  } else if type_id == SecKey::type_id() {
    Reference::Key(unsafe { SecKey::wrap_under_get_rule(item as *mut _) })
  } else if type_id == SecIdentity::type_id() {
    Reference::Identity(unsafe { SecIdentity::wrap_under_get_rule(item as *mut _) })
  } else {
    return SearchResult::Other;
  };

  SearchResult::Ref(reference)
}

#[cfg(target_os = "macos")]
#[allow(non_upper_case_globals)]
#[inline(always)]
fn cvt(
  err: core_foundation::base::OSStatus,
) -> std::result::Result<(), security_framework::base::Error> {
  use security_framework_sys::base::errSecSuccess;

  match err {
    errSecSuccess => Ok(()),
    err => Err(security_framework::base::Error::from_code(err)),
  }
}

#[cfg(target_os = "windows")]
fn find_credentials_(
  service: &str,
  target: Option<String>,
) -> std::result::Result<Vec<(String, String)>, anyhow::Error> {
  use byteorder::ByteOrder;
  use windows::Win32::Foundation::ERROR_NOT_FOUND;
  use windows::Win32::Security::Credentials::{
    CRED_ENUMERATE_FLAGS, CRED_TYPE_DOMAIN_PASSWORD, CRED_TYPE_GENERIC, CREDENTIALW,
    CredEnumerateW, CredFree,
  };
  use windows::core::PCWSTR;

  fn to_wstr(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
  }

  fn extract_password(credential: &CREDENTIALW) -> std::result::Result<String, anyhow::Error> {
    let blob_pointer: *const u8 = credential.CredentialBlob;
    let blob_len: usize = credential.CredentialBlobSize as usize;
    let blob = unsafe { std::slice::from_raw_parts(blob_pointer, blob_len) };
    if blob.len() % 2 != 0 {
      return Err(anyhow::anyhow!("Not a valid utf16 blob"));
    }
    let mut blob_u16 = vec![0; blob.len() / 2];
    byteorder::LittleEndian::read_u16_into(blob, &mut blob_u16);
    String::from_utf16(&blob_u16).map_err(anyhow::Error::from)
  }

  unsafe fn from_wstr(ws: *const u16) -> String {
    if ws.is_null() {
      return String::new();
    }
    let len = (0..).take_while(|&i| unsafe { *ws.offset(i) } != 0).count();
    let slice = unsafe { std::slice::from_raw_parts(ws, len) };
    String::from_utf16_lossy(slice)
  }

  unsafe {
    let mut count: u32 = 0;
    let mut p_credentials: *mut *mut CREDENTIALW = std::ptr::null_mut();

    let filter = target.unwrap_or_else(|| format!("*.{service}"));
    if let Err(err) = CredEnumerateW(
      PCWSTR::from_raw(to_wstr(&filter).as_ptr()),
      Some(CRED_ENUMERATE_FLAGS::default()),
      &mut count,
      &mut p_credentials,
    ) {
      CredFree(p_credentials.cast());
      if err == ERROR_NOT_FOUND.to_hresult().into() {
        return Ok(vec![]);
      } else {
        return Err(anyhow::anyhow!("Failed to enumerate credentials {:?}", err));
      }
    }
    let mut credentials_vec: Vec<(String, String)> = vec![];
    let credentials = std::slice::from_raw_parts(p_credentials, count as usize);
    for credential in credentials.iter() {
      if let Some(credential) = credential.as_mut() {
        if credential.Type != CRED_TYPE_GENERIC && credential.Type != CRED_TYPE_DOMAIN_PASSWORD {
          continue;
        }

        let user = from_wstr(credential.UserName.as_ptr().cast());
        let password = extract_password(credential)?;

        credentials_vec.push((user, password));
      }
    }

    CredFree(p_credentials as *mut _);
    return Ok(credentials_vec);
  }
}

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
fn find_credentials_(
  service: &str,
  _target: Option<String>,
) -> std::result::Result<Vec<(String, String)>, anyhow::Error> {
  store::ensure_default_store();

  let spec = std::collections::HashMap::from([("service", service)]);
  let entries = keyring_core::Entry::search(&spec)
    .map_err(|e| anyhow::anyhow!("{e}"))?;

  let mut result = Vec::new();
  for entry in entries {
    if let Some((_, account)) = entry.get_specifiers() {
      if let Ok(password) = entry.get_password() {
        result.push((account, password));
      }
    }
  }
  Ok(result)
}
