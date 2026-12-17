//! A key of pqse: ML-DSA-87 alone, or a composite key of RFC 10073
//! ([`pq_backends::composite`]), which adds a P-384 half.
//!
//! The halves of a composite key are two Secure Enclave keys with a blob each. They are made
//! together, with the same access control and protection class, and they sign together: a
//! signature needs both. [`SeKey`] lets them sign nothing but the RFC's message representative M',
//! because the RFC forbids any other use of a half (sections 5.3 and 9.3).

use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use pq_backends::composite::{self, Half, LABEL};
use pq_backends::{PK_LEN, SIG_LEN, p384};

use crate::adapters::{CryptoKit, composite_spki_pem, spki_pem};
use crate::apple::p384::SeP384Key;
use crate::apple::{AccessPolicy, AuthContext, ErrorKind, Protection, SeError, SeMlDsa87Key, SignConstraint, blob};

/// What a key is made of. It decides the format of public keys and signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    MlDsa87,
    /// ML-DSA-87 and P-384, `id-MLDSA87-ECDSA-P384-SHA512`.
    Composite,
}

impl KeyType {
    /// For messages: "ML-DSA-87 key", "composite key".
    pub fn name(self) -> &'static str {
        match self {
            KeyType::MlDsa87 => "ML-DSA-87",
            KeyType::Composite => "composite",
        }
    }

    /// The algorithm's name in its standard.
    pub fn algorithm(self) -> &'static str {
        match self {
            KeyType::MlDsa87 => "ML-DSA-87",
            KeyType::Composite => composite::ALGORITHM,
        }
    }

    /// The parts of a signature that are verified on their own.
    pub fn halves(self) -> &'static [Half] {
        match self {
            KeyType::MlDsa87 => &[Half::MlDsa87],
            KeyType::Composite => &Half::BOTH,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            KeyType::MlDsa87 => PK_LEN,
            KeyType::Composite => composite::PK_LEN,
        }
    }

    /// How long a signature can be. The P-384 half is DER and has at least 8 bytes.
    pub fn signature_len(self) -> RangeInclusive<usize> {
        match self {
            KeyType::MlDsa87 => SIG_LEN..=SIG_LEN,
            KeyType::Composite => SIG_LEN + 8..=composite::SIG_MAX,
        }
    }

    /// The type of key whose public keys have this length.
    pub fn of_public_key(pk: &[u8]) -> Option<KeyType> {
        [KeyType::MlDsa87, KeyType::Composite].into_iter().find(|k| k.public_key_len() == pk.len())
    }

    /// Cuts a signature into its halves.
    pub fn split_signature(self, sig: &[u8]) -> Vec<(Half, &[u8])> {
        match self {
            KeyType::MlDsa87 => vec![(Half::MlDsa87, sig)],
            KeyType::Composite => {
                let (mldsa, p384) = sig.split_at(sig.len().min(SIG_LEN));
                vec![(Half::MlDsa87, mldsa), (Half::P384, p384)]
            }
        }
    }

    /// Makes an error about a composite key name the half.
    fn naming(self, half: Half) -> impl Fn(SeError) -> SeError {
        move |e| match self {
            KeyType::MlDsa87 => e,
            KeyType::Composite => e.of_half(half),
        }
    }
}

/// The Secure Enclave blob of a key, or both blobs of a composite key.
#[derive(Clone, PartialEq, Eq)]
pub struct Blobs {
    pub mldsa: Vec<u8>,
    /// The P-384 half of a composite key.
    pub p384: Option<Vec<u8>>,
}

/// What a key's blobs say about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLayout {
    /// What signing requires, for either half.
    pub sign: SignConstraint,
    pub protection: Protection,
    /// The whole public key.
    pub public_key: Vec<u8>,
}

/// Why [`Blobs::layout`] cannot say what a key requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// A blob is not in a layout pqse knows.
    Unknown(String),
    /// Both blobs of a composite key are, but they say different things.
    HalvesDiffer(String),
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (LayoutError::Unknown(why) | LayoutError::HalvesDiffer(why)) = self;
        f.write_str(why)
    }
}

impl Blobs {
    pub fn key_type(&self) -> KeyType {
        if self.p384.is_some() { KeyType::Composite } else { KeyType::MlDsa87 }
    }

    /// Checks the layout of the blobs ([`blob`]) and reads what they say. The halves of a composite
    /// key must be protected alike: if one signed with less authentication than the other, the
    /// commands would describe the key wrongly.
    pub fn layout(&self) -> Result<KeyLayout, LayoutError> {
        let Some(p384) = &self.p384 else {
            let l = blob::check(&self.mldsa).map_err(LayoutError::Unknown)?;
            return Ok(KeyLayout { sign: l.sign, protection: l.protection, public_key: l.public_key.to_vec() });
        };
        let unknown = |half: Half| move |why: String| LayoutError::Unknown(format!("{half} half: {why}"));
        let a = blob::check(&self.mldsa).map_err(unknown(Half::MlDsa87))?;
        let b = blob::check_p384(p384).map_err(unknown(Half::P384))?;
        if (a.sign, a.protection) != (b.sign, b.protection) {
            return Err(LayoutError::HalvesDiffer(format!(
                "its halves are not protected alike: {} {}; {}, {} {}; {}",
                Half::MlDsa87,
                a.sign.describe(),
                a.protection,
                Half::P384,
                b.sign.describe(),
                b.protection
            )));
        }
        let public_key = composite::join_public_key(&a.public_key, &b.public_key).to_vec();
        Ok(KeyLayout { sign: a.sign, protection: a.protection, public_key })
    }
}

/// A key in this Mac's Secure Enclave.
#[derive(Clone)]
pub struct SeKey {
    mldsa: SeMlDsa87Key,
    p384: Option<SeP384Key>,
    public_key: Vec<u8>,
}

impl std::fmt::Debug for SeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeKey")
            .field("type", &self.key_type())
            .field("public_key", &hex::encode(&self.public_key[..8]))
            .finish()
    }
}

impl SeKey {
    /// Creates a key in the Secure Enclave. No dialog, whatever the policy.
    pub fn generate(kind: KeyType, policy: AccessPolicy, protection: Protection) -> Result<Self, SeError> {
        let mldsa = SeMlDsa87Key::generate(policy, protection).map_err(kind.naming(Half::MlDsa87))?;
        let p384 = match kind {
            KeyType::MlDsa87 => None,
            KeyType::Composite => Some(SeP384Key::generate(policy, protection).map_err(kind.naming(Half::P384))?),
        };
        Ok(Self::join(mldsa, p384))
    }

    /// Loads a key from its blobs through the Secure Enclave (no dialog). They must give the key
    /// with this public key.
    pub fn load(blobs: Blobs, public_key: &[u8]) -> Result<Self, SeError> {
        let kind = blobs.key_type();
        if public_key.len() != kind.public_key_len() {
            return Err(SeError::invalid_argument(format!(
                "the public key is {} bytes, expected {}",
                public_key.len(),
                kind.public_key_len()
            )));
        }
        let (mldsa_pk, p384_pk) = public_key.split_at(PK_LEN);
        let mldsa = SeMlDsa87Key::load(blobs.mldsa)
            .and_then(|k| if k.public_key() == mldsa_pk { Ok(k) } else { Err(SeError::other_key()) })
            .map_err(kind.naming(Half::MlDsa87))?;
        let p384 = match blobs.p384 {
            None => None,
            Some(blob) => {
                let pk: &[u8; p384::PK_LEN] = p384_pk.try_into().expect("length checked");
                Some(SeP384Key::load(blob, pk).map_err(kind.naming(Half::P384))?)
            }
        };
        Ok(Self::join(mldsa, p384))
    }

    fn join(mldsa: SeMlDsa87Key, p384: Option<SeP384Key>) -> Self {
        let public_key = match &p384 {
            None => mldsa.public_key().to_vec(),
            Some(k) => composite::join_public_key(mldsa.public_key(), k.public_key()).to_vec(),
        };
        SeKey { mldsa, p384, public_key }
    }

    pub fn key_type(&self) -> KeyType {
        if self.p384.is_some() { KeyType::Composite } else { KeyType::MlDsa87 }
    }

    /// 2592 bytes, or 2689 for a composite key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The public key as a PEM SubjectPublicKeyInfo.
    pub fn public_key_pem(&self) -> String {
        match &self.p384 {
            None => spki_pem(self.mldsa.public_key()),
            Some(p384) => composite_spki_pem(&composite::join_public_key(self.mldsa.public_key(), p384.public_key())),
        }
    }

    pub fn blobs(&self) -> Blobs {
        Blobs { mldsa: self.mldsa.blob().to_vec(), p384: self.p384.as_ref().map(|k| k.blob().to_vec()) }
    }

    /// What the blobs say ([`Blobs::layout`]). An error is possible for a new key (`keygen` then
    /// refuses it) and, if a layout is unknown, for a key used with `PQSE_UNCHECKED_BLOBS=1`.
    pub fn layout(&self) -> Result<KeyLayout, LayoutError> {
        self.blobs().layout()
    }

    /// Signs `msg` with one half. `ctx`, `auth` and `timeout` as in [`SeMlDsa87Key::sign`].
    ///
    /// The halves of a composite key sign M', so what they return is no signature of `msg`: only
    /// both together are. An ML-DSA-87 key counts as having one half, which signs `msg` itself.
    pub fn sign_half(
        &self,
        half: Half,
        msg: &[u8],
        ctx: Option<&[u8]>,
        auth: &AuthContext,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, SeError> {
        let signed = match (&self.p384, half) {
            (None, Half::MlDsa87) => self.mldsa.sign(msg, ctx, auth, timeout).map(|s| s.to_vec()),
            (None, Half::P384) => Err(SeError::invalid_argument("the key has no P-384 half")),
            (Some(p384), _) => {
                let m = composite::message_representative(msg, ctx).map_err(SeError::invalid_argument)?;
                match half {
                    Half::MlDsa87 => self.mldsa.sign(&m, Some(&LABEL[..]), auth, timeout).map(|s| s.to_vec()),
                    Half::P384 => p384.sign(&m, auth, timeout),
                }
            }
        };
        signed.map_err(self.key_type().naming(half))
    }

    /// Signs `msg`, with both halves for a composite key, ML-DSA-87 first: there is a signature
    /// only if both signed. `timeout` is for each half.
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: Option<&[u8]>,
        auth: &AuthContext,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, SeError> {
        let mut sig = Vec::new();
        for &half in self.key_type().halves() {
            sig.extend(self.sign_half(half, msg, ctx, auth, timeout)?);
        }
        Ok(sig)
    }

    /// Signs `msg` with a context that may show a dialog, whose text is `reason`. Returns the
    /// signature and the number of dialogs allowed for it. Afterwards `auth` can show no dialog.
    ///
    /// For a composite key one dialog is enough (measured on macOS 27.2.1 with Touch ID): the
    /// ML-DSA-87 half asks for it, then the P-384 half signs with that authentication and dialogs
    /// forbidden. If the Secure Enclave refuses that, a second dialog is allowed, and its text says
    /// what it is for.
    pub fn sign_prompting(
        &self,
        msg: &[u8],
        ctx: Option<&[u8]>,
        auth: &AuthContext,
        reason: &str,
        timeout: Duration,
    ) -> Result<(Vec<u8>, usize), SeError> {
        let first = self.sign_half(Half::MlDsa87, msg, ctx, auth, Some(timeout));
        auth.set_non_interactive(true);
        let mut sig = first?;
        if self.p384.is_none() {
            return Ok((sig, 1));
        }
        let (p384, dialogs) = match self.sign_half(Half::P384, msg, ctx, auth, Some(timeout)) {
            Err(e) if e.kind == ErrorKind::InteractionNotAllowed => {
                auth.set_reason(&format!("{reason}: second dialog, for the P-384 half of the same signature"));
                auth.set_non_interactive(false);
                let second = self.sign_half(Half::P384, msg, ctx, auth, Some(timeout));
                auth.set_non_interactive(true);
                (second?, 2)
            }
            first => (first?, 1),
        };
        sig.extend(p384);
        Ok((sig, dialogs))
    }
}

/// [`se_usable`](crate::apple::se_usable) for composite keys: a throwaway one without
/// authentication must sign silently, and CryptoKit must accept both halves.
pub fn composite_usable(protection: Protection) -> Result<Duration, SeError> {
    let start = Instant::now();
    let key = SeKey::generate(KeyType::Composite, AccessPolicy::None, protection)?;
    let msg = b"pqse functional probe";
    let sig = key.sign(msg, None, &AuthContext::non_interactive(), Some(Duration::from_secs(15)))?;
    match composite::verify(&CryptoKit, &CryptoKit, key.public_key(), msg, None, &sig) {
        v if v.is_accept() => Ok(start.elapsed()),
        v => Err(SeError::internal(format!("the probe signature did not verify: {}", v.reason()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_tell_the_type() {
        for kind in [KeyType::MlDsa87, KeyType::Composite] {
            assert_eq!(KeyType::of_public_key(&vec![0; kind.public_key_len()]), Some(kind));
        }
        assert_eq!(KeyType::of_public_key(&[0; 97]), None);
        assert_eq!(KeyType::MlDsa87.signature_len(), 4627..=4627);
        assert_eq!(KeyType::Composite.signature_len(), 4635..=4731);
    }
}
