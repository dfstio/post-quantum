//! Access policies for Secure Enclave keys: what the user must do before the key signs.

use serde::{Deserialize, Serialize};

// SecAccessControlCreateFlags bits (Security/SecAccessControl.h).
pub const FLAG_USER_PRESENCE: u64 = 1 << 0;
pub const FLAG_BIOMETRY_ANY: u64 = 1 << 1;
pub const FLAG_BIOMETRY_CURRENT_SET: u64 = 1 << 3;
pub const FLAG_DEVICE_PASSCODE: u64 = 1 << 4;
/// Always added by the bridge; the Secure Enclave requires it.
pub const FLAG_PRIVATE_KEY_USAGE: u64 = 1 << 30;

/// The `--auth` choices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum AccessPolicy {
    /// No authentication: any process of this user can sign, while the Mac is unlocked
    /// (when-unlocked) or at any time after the first login (after-first-unlock).
    None,
    /// Touch ID only, bound to the fingers enrolled now (`.biometryCurrentSet`). Adding or
    /// removing a finger disables the key.
    TouchId,
    /// Touch ID, any enrolled finger (`.biometryAny`), including fingers added later. The login
    /// password does not stand in (measured).
    TouchIdAny,
    /// Touch ID, the login password or a paired Apple Watch (`.userPresence`).
    UserPresence,
}

impl AccessPolicy {
    /// SecAccessControl flags, without `.privateKeyUsage` (the bridge adds it).
    pub fn flags(self) -> u64 {
        match self {
            AccessPolicy::None => 0,
            AccessPolicy::TouchId => FLAG_BIOMETRY_CURRENT_SET,
            AccessPolicy::TouchIdAny => FLAG_BIOMETRY_ANY,
            AccessPolicy::UserPresence => FLAG_USER_PRESENCE,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            AccessPolicy::None => "none",
            AccessPolicy::TouchId => "touch-id",
            AccessPolicy::TouchIdAny => "touch-id-any",
            AccessPolicy::UserPresence => "user-presence",
        }
    }

    pub fn swift_flags(self) -> &'static str {
        match self {
            AccessPolicy::None => "[.privateKeyUsage]",
            AccessPolicy::TouchId => "[.privateKeyUsage, .biometryCurrentSet]",
            AccessPolicy::TouchIdAny => "[.privateKeyUsage, .biometryAny]",
            AccessPolicy::UserPresence => "[.privateKeyUsage, .userPresence]",
        }
    }

    pub fn requires_auth(self) -> bool {
        self != AccessPolicy::None
    }

    pub fn needs_biometry(self) -> bool {
        matches!(self, AccessPolicy::TouchId | AccessPolicy::TouchIdAny)
    }
}

impl std::fmt::Display for AccessPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// When the key can be used at all (data protection class of the key).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    /// Only while the Mac is unlocked (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
    WhenUnlocked,
    /// Any time after the first unlock since boot
    /// (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
    AfterFirstUnlock,
}

impl Protection {
    pub fn id(self) -> i32 {
        match self {
            Protection::WhenUnlocked => 0,
            Protection::AfterFirstUnlock => 1,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Protection::WhenUnlocked => "when-unlocked",
            Protection::AfterFirstUnlock => "after-first-unlock",
        }
    }
}

impl std::fmt::Display for Protection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}
