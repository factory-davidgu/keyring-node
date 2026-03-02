use std::sync::Once;

static INIT_DEFAULT: Once = Once::new();

/// Initialize the default credential store for the current platform.
/// On macOS this uses the legacy keychain store (file-based).
/// On Linux this uses secret-service with keyutils fallback.
/// On Windows this uses the Windows Credential Store.
pub fn ensure_default_store() {
  INIT_DEFAULT.call_once(|| {
    if let Err(e) = init_platform_store() {
      eprintln!("Failed to initialize keyring store: {e}");
    }
  });
}

fn init_platform_store() -> Result<(), keyring_core::Error> {
  #[cfg(target_os = "macos")]
  {
    use apple_native_keyring_store::keychain::Store;
    let store = Store::new()?;
    keyring_core::set_default_store(store);
  }

  #[cfg(target_os = "windows")]
  {
    use windows_native_keyring_store::Store;
    let store = Store::new()?;
    keyring_core::set_default_store(store);
  }

  #[cfg(target_os = "linux")]
  {
    // Try dbus secret service first, fall back to keyutils
    match dbus_secret_service_keyring_store::Store::new() {
      Ok(store) => keyring_core::set_default_store(store),
      Err(_) => {
        let store = linux_keyutils_keyring_store::Store::new()?;
        keyring_core::set_default_store(store);
      }
    }
  }

  #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
  {
    let store = zbus_secret_service_keyring_store::Store::new()?;
    keyring_core::set_default_store(store);
  }

  Ok(())
}

/// Create a keyring-core Entry using the protected store with an access group (macOS only).
/// On non-macOS platforms this falls back to the default store Entry.
#[allow(unused_variables)]
pub fn build_entry_with_access_group(
  service: &str,
  username: &str,
  access_group: &str,
) -> Result<keyring_core::Entry, anyhow::Error> {
  #[cfg(target_os = "macos")]
  {
    use apple_native_keyring_store::protected::Cred;
    let entry = Cred::build(
      service,
      username,
      Default::default(), // AccessPolicy::WhenUnlocked
      Some(access_group.to_string()),
      false, // no cloud sync
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(entry)
  }

  #[cfg(not(target_os = "macos"))]
  {
    ensure_default_store();
    let entry = keyring_core::Entry::new(service, username)
      .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(entry)
  }
}
