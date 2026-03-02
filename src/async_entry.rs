use std::sync::Arc;

use napi::bindgen_prelude::*;
use napi_derive::napi;

use crate::store;

#[napi]
pub struct AsyncEntry {
  inner: Arc<keyring_core::Entry>,
}

#[napi]
impl AsyncEntry {
  #[napi(constructor)]
  /// Create an entry for the given service and username.
  ///
  /// The default credential builder is used.
  pub fn new(service: String, username: String) -> Result<Self> {
    store::ensure_default_store();

    Ok(Self {
      inner: Arc::new(
        keyring_core::Entry::new(&service, &username)
          .map_err(|e| anyhow::anyhow!("{e}"))?,
      ),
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
        inner: Arc::new(
          keyring_core::Entry::new_with_modifiers(&service, &username, &modifiers)
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        ),
      })
    }

    #[cfg(not(target_os = "macos"))]
    {
      let mut modifiers = std::collections::HashMap::new();
      modifiers.insert("target", target.as_str());
      Ok(Self {
        inner: Arc::new(
          keyring_core::Entry::new_with_modifiers(&service, &username, &modifiers)
            .map_err(|e| anyhow::anyhow!("{e}"))?,
        ),
      })
    }
  }

  #[napi(factory)]
  /// Create an entry for the given service and username with a macOS keychain access group.
  ///
  /// On macOS, this uses the Protected Data keychain with the specified access group,
  /// enabling credential sharing between apps signed with the same Team ID.
  ///
  /// On other platforms, the access group is ignored and the default store is used.
  pub fn with_access_group(
    service: String,
    username: String,
    access_group: String,
  ) -> Result<Self> {
    Ok(Self {
      inner: Arc::new(
        store::build_entry_with_access_group(&service, &username, &access_group)?,
      ),
    })
  }

  #[napi(ts_return_type = "Promise<void>")]
  /// Set the password for this entry.
  pub fn set_password(
    &self,
    password: String,
    signal: Option<AbortSignal>,
  ) -> AsyncTask<EntryTask> {
    AsyncTask::with_optional_signal(
      EntryTask {
        inner: self.inner.clone(),
        kind: TaskKind::SetPassword(password),
      },
      signal,
    )
  }

  #[napi(ts_return_type = "Promise<void>")]
  /// Set the secret for this entry.
  pub fn set_secret(&self, secret: &[u8], signal: Option<AbortSignal>) -> AsyncTask<EntryTask> {
    AsyncTask::with_optional_signal(
      EntryTask {
        inner: self.inner.clone(),
        kind: TaskKind::SetSecret(secret.to_vec()),
      },
      signal,
    )
  }

  #[napi(ts_return_type = "Promise<string | undefined>")]
  /// Retrieve the password saved for this entry.
  pub fn get_password(&self, signal: Option<AbortSignal>) -> AsyncTask<PasswordTask> {
    AsyncTask::with_optional_signal(
      PasswordTask {
        inner: self.inner.clone(),
      },
      signal,
    )
  }

  #[napi(ts_return_type = "Promise<Uint8Array | undefined>")]
  /// Retrieve the secret saved for this entry.
  pub fn get_secret(&self, signal: Option<AbortSignal>) -> AsyncTask<SecretTask> {
    AsyncTask::with_optional_signal(
      SecretTask {
        inner: self.inner.clone(),
      },
      signal,
    )
  }

  #[napi(ts_return_type = "Promise<boolean>")]
  /// Delete the underlying credential for this entry.
  pub fn delete_credential(&self, signal: Option<AbortSignal>) -> AsyncTask<EntryTask> {
    AsyncTask::with_optional_signal(
      EntryTask {
        inner: self.inner.clone(),
        kind: TaskKind::DeleteCredential,
      },
      signal,
    )
  }

  #[napi]
  /// Alias for `deleteCredential`
  pub fn delete_password(&self, signal: Option<AbortSignal>) -> AsyncTask<EntryTask> {
    self.delete_credential(signal)
  }
}

#[allow(clippy::enum_variant_names)]
enum TaskKind {
  SetPassword(String),
  SetSecret(Vec<u8>),
  DeleteCredential,
}

pub struct EntryTask {
  inner: Arc<keyring_core::Entry>,
  kind: TaskKind,
}

pub struct PasswordTask {
  inner: Arc<keyring_core::Entry>,
}

#[napi]
impl Task for PasswordTask {
  type Output = Option<String>;
  type JsValue = Option<String>;

  fn compute(&mut self) -> Result<Self::Output> {
    Ok(self.inner.get_password().ok())
  }

  fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
    Ok(output)
  }
}

pub struct SecretTask {
  inner: Arc<keyring_core::Entry>,
}

#[napi]
impl Task for SecretTask {
  type Output = Option<Vec<u8>>;
  type JsValue = Option<Vec<u8>>;

  fn compute(&mut self) -> Result<Self::Output> {
    Ok(self.inner.get_secret().ok())
  }

  fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
    Ok(output)
  }
}

#[napi]
impl Task for EntryTask {
  type Output = Option<bool>;
  type JsValue = Option<bool>;

  fn compute(&mut self) -> Result<Self::Output> {
    match self.kind {
      TaskKind::DeleteCredential => Ok(Some(self.inner.delete_credential().is_ok())),
      TaskKind::SetPassword(ref password) => {
        self
          .inner
          .set_password(password)
          .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(None)
      }
      TaskKind::SetSecret(ref secret) => {
        self.inner.set_secret(secret).map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(None)
      }
    }
  }

  fn resolve(&mut self, _env: Env, output: Self::Output) -> Result<Self::JsValue> {
    Ok(output)
  }
}
