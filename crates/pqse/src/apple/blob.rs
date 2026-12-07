//! The Secure Enclave key blob (`dataRepresentation`): pqse checks its layout and reads from its
//! access control list (ACL) what the Secure Enclave enforces.
//!
//! The blob is a property list written as DER: a dictionary is a SET of
//! `SEQUENCE { UTF8String key, value }`. On macOS 27.2.1 (M2 Max), every blob CryptoKit wrote had
//! this layout, for each of the four pqse policies and both protection classes, with the entries
//! in this order and every length in its shortest form:
//!
//! ```text
//! OCTET STRING {
//!   "rk": { "bid": 4 bytes, "pub": the 2592-byte public key, "rko": 0, "kt": 0x10,
//!           "wk": 40 bytes (the wrapped key), "bc": 9 (when-unlocked) or 10 (after-first-unlock),
//!           "kv": 2, "kid": 16 bytes, "rkm": 32 bytes }
//!   "ed": { "acl": { "ock": C, "odel": true, "osgn": C, "oa": true, "okd": C } }
//! }
//! ```
//!
//! C is one constraint, written three times; `osgn` is the one for signing:
//!
//! | C | policy |
//! |---|---|
//! | `true` | `none`: no authentication |
//! | `{ "cbio": { "pbioc": 16 bytes } }` | `touch-id-any`: biometry, any enrolled finger (`.biometryAny`) |
//! | `{ "cbio": { "pbioc": 16 bytes, "pbioh": 32 bytes } }` | `touch-id`: biometry, the fingers enrolled at creation (`.biometryCurrentSet`) |
//! | `{ "cpo": "DeviceOwnerAuthentication" }` | `user-presence`: biometry, the login password or a paired Apple Watch (`.userPresence`) |
//!
//! [`check`] accepts these eight layouts and nothing else. Only the contents of the byte strings
//! may differ from blob to blob: bid, pub, wk, kid and rkm, and the enrollment hashes pbioc and
//! pbioh, which must be the same in all three copies of C. `testdata/blobs` holds the eight
//! layouts with those contents zeroed.
//!
//! The ACL, not the policy in pqse's JSON metadata, is what the Secure Enclave enforces. [`check`]
//! reads from the blob the sign constraint, the protection class and the public key. pqse uses
//! only keys whose blob is in a layout it knows: the policy it trusts is the one it reads from the
//! ACL, and a key whose ACL it cannot read might sign with less authentication than its file says.
//! keygen refuses to save a key whose blob is in another layout.
//!
//! `PQSE_UNCHECKED_BLOBS=1` turns the check off, for a future macOS that writes another layout;
//! pqse then prints a warning.

use std::ops::Range;

use pq_backends::PK_LEN;

use super::policy::{AccessPolicy, Protection};

/// What the ACL requires before the key signs (`osgn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignConstraint {
    /// No authentication.
    Always,
    /// Biometry; `current_set` = bound to the fingers enrolled when the key was made.
    Biometry { current_set: bool },
    /// Biometry, the login password or a paired Apple Watch (LAPolicy deviceOwnerAuthentication;
    /// the Watch measured on macOS 27.2.1).
    DeviceOwnerAuthentication,
}

impl SignConstraint {
    /// The pqse policy that produces this constraint.
    pub fn policy(self) -> AccessPolicy {
        match self {
            SignConstraint::Always => AccessPolicy::None,
            SignConstraint::Biometry { current_set: true } => AccessPolicy::TouchId,
            SignConstraint::Biometry { current_set: false } => AccessPolicy::TouchIdAny,
            SignConstraint::DeviceOwnerAuthentication => AccessPolicy::UserPresence,
        }
    }

    pub fn describe(self) -> String {
        match self {
            SignConstraint::Always => "no authentication",
            SignConstraint::Biometry { current_set: true } => "biometry, current enrollment only",
            SignConstraint::Biometry { current_set: false } => "biometry, any enrolled finger",
            SignConstraint::DeviceOwnerAuthentication => "biometry, login password or Apple Watch",
        }
        .to_owned()
    }
}

/// What a checked blob says about its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// What signing requires (the ACL's `osgn`).
    pub sign: SignConstraint,
    /// The protection class (`rk.bc`).
    pub protection: Protection,
    /// The public key stored in the blob (`rk.pub`).
    pub public_key: Box<[u8; PK_LEN]>,
    /// The byte ranges that differ from key to key (zeroed by [`skeleton`]). Every other byte is
    /// fixed by the layout.
    pub key_specific: Vec<Range<usize>>,
}

/// Whether `PQSE_UNCHECKED_BLOBS=1` asks to skip the layout check.
pub fn unchecked() -> bool {
    skips_check(std::env::var_os("PQSE_UNCHECKED_BLOBS").as_deref())
}

fn skips_check(value: Option<&std::ffi::OsStr>) -> bool {
    value == Some(std::ffi::OsStr::new("1"))
}

/// Checks that `blob` has one of the observed layouts (see the module documentation) and reads
/// what it says about the key.
pub fn check(blob: &[u8]) -> Result<Layout, String> {
    let mut whole = Der { rest: blob, at: 0 };
    let mut outer = whole.read(OCTET_STRING, "the key blob")?;
    whole.end("the key blob")?;
    let mut root = outer.read(SET, "the key blob's dictionary")?;
    outer.end("the key blob's OCTET STRING")?;
    let mut ranges = Vec::new();

    let mut rk = value(&mut root, "", "rk", SET)?;
    bytes(&mut rk, "rk", "bid", 4, &mut ranges)?;
    let public_key = bytes(&mut rk, "rk", "pub", PK_LEN, &mut ranges)?;
    number(&mut rk, "rk", "rko", &[0])?;
    number(&mut rk, "rk", "kt", &[0x10])?;
    bytes(&mut rk, "rk", "wk", 40, &mut ranges)?;
    let protection = match number(&mut rk, "rk", "bc", &[9, 10])? {
        9 => Protection::WhenUnlocked,
        _ => Protection::AfterFirstUnlock,
    };
    number(&mut rk, "rk", "kv", &[2])?;
    bytes(&mut rk, "rk", "kid", 16, &mut ranges)?;
    bytes(&mut rk, "rk", "rkm", 32, &mut ranges)?;
    rk.end("rk")?;

    let mut ed = value(&mut root, "", "ed", SET)?;
    root.end("the key blob's dictionary")?;
    let mut acl = value(&mut ed, "ed", "acl", SET)?;
    ed.end("ed")?;
    let (ock, _) = constraint(&mut acl, "ock", &mut ranges)?;
    yes(&mut acl, "ed.acl", "odel")?;
    let (osgn, sign) = constraint(&mut acl, "osgn", &mut ranges)?;
    yes(&mut acl, "ed.acl", "oa")?;
    let (okd, _) = constraint(&mut acl, "okd", &mut ranges)?;
    acl.end("ed.acl")?;
    if ock != osgn || okd != osgn {
        return Err("ed.acl: ock, osgn and okd differ (the Secure Enclave writes one constraint three times)".into());
    }

    let public_key: [u8; PK_LEN] = public_key.try_into().expect("length checked");
    Ok(Layout { sign, protection, public_key: Box::new(public_key), key_specific: ranges })
}

/// `blob` with its key-specific bytes zeroed. All blobs of one policy and protection class have
/// the same skeleton; `testdata/blobs` holds the eight observed ones.
pub fn skeleton(blob: &[u8]) -> Result<Vec<u8>, String> {
    let layout = check(blob)?;
    let mut b = blob.to_vec();
    for r in layout.key_specific {
        b[r].fill(0);
    }
    Ok(b)
}

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const UTF8_STRING: u8 = 0x0c;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;

/// A position in the blob's DER. Elements are read in order, each with the tag the layout
/// expects there, and every length must be in its shortest form.
#[derive(Clone, Copy)]
struct Der<'a> {
    rest: &'a [u8],
    /// The offset of `rest` in the blob.
    at: usize,
}

impl<'a> Der<'a> {
    /// Reads the next element, which must have tag `tag`; returns its content.
    fn read(&mut self, tag: u8, what: &str) -> Result<Der<'a>, String> {
        let found = *self.rest.first().ok_or_else(|| format!("{what} is missing"))?;
        if found != tag {
            return Err(format!("{what} has tag {found:#04x}, expected {tag:#04x}"));
        }
        let (len, header) =
            length(&self.rest[1..]).ok_or_else(|| format!("{what} has a malformed or non-minimal length"))?;
        let start = 1 + header;
        let content =
            self.rest.get(start..start + len).ok_or_else(|| format!("{what} is longer than what contains it"))?;
        let inner = Der { rest: content, at: self.at + start };
        self.rest = &self.rest[start + len..];
        self.at += start + len;
        Ok(inner)
    }

    /// Nothing may follow.
    fn end(&self, what: &str) -> Result<(), String> {
        match self.rest.len() {
            0 => Ok(()),
            n => Err(format!("{n} unexpected bytes at the end of {what}")),
        }
    }

    /// Reads the next dictionary entry, which must have key `key`; returns the rest of the
    /// entry (its value).
    fn entry(&mut self, dict: &str, key: &str) -> Result<Der<'a>, String> {
        let what = path(dict, key);
        let mut entry = self.read(SEQUENCE, &format!("the entry {what}"))?;
        let name = entry.read(UTF8_STRING, &format!("the key of {what}"))?;
        if name.rest != key.as_bytes() {
            let found = String::from_utf8_lossy(name.rest);
            return Err(format!(
                "{} has the key {found:?} where {key:?} belongs",
                if dict.is_empty() { "the key blob" } else { dict }
            ));
        }
        Ok(entry)
    }

    /// The key of the next dictionary entry, without reading it.
    fn peek_key(&self) -> Option<&'a [u8]> {
        let mut copy = *self;
        let mut entry = copy.read(SEQUENCE, "").ok()?;
        Some(entry.read(UTF8_STRING, "").ok()?.rest)
    }
}

fn path(dict: &str, key: &str) -> String {
    if dict.is_empty() { key.to_owned() } else { format!("{dict}.{key}") }
}

/// A definite length in its shortest form: (length, bytes it takes). Blobs are under 64 KiB.
fn length(buf: &[u8]) -> Option<(usize, usize)> {
    match *buf.first()? {
        n @ 0..=0x7f => Some((n as usize, 1)),
        0x81 => match *buf.get(1)? {
            n @ 0x80.. => Some((n as usize, 2)),
            _ => None,
        },
        0x82 => {
            let n = u16::from_be_bytes([*buf.get(1)?, *buf.get(2)?]) as usize;
            (n >= 0x100).then_some((n, 3))
        }
        _ => None,
    }
}

/// Reads the next entry of `dict`, which must have key `key` and a single `tag` value.
fn value<'a>(dict: &mut Der<'a>, name: &str, key: &str, tag: u8) -> Result<Der<'a>, String> {
    let what = path(name, key);
    let mut entry = dict.entry(name, key)?;
    let v = entry.read(tag, &what)?;
    entry.end(&format!("the entry {what}"))?;
    Ok(v)
}

/// A byte string of exactly `len` bytes; its place is recorded as key-specific.
fn bytes<'a>(
    dict: &mut Der<'a>,
    name: &str,
    key: &str,
    len: usize,
    ranges: &mut Vec<Range<usize>>,
) -> Result<&'a [u8], String> {
    let v = value(dict, name, key, OCTET_STRING)?;
    if v.rest.len() != len {
        return Err(format!("{} is {} bytes, expected {len}", path(name, key), v.rest.len()));
    }
    ranges.push(v.at..v.at + len);
    Ok(v.rest)
}

/// A one-byte INTEGER with one of the `allowed` values.
fn number(dict: &mut Der<'_>, name: &str, key: &str, allowed: &[u8]) -> Result<u8, String> {
    let v = value(dict, name, key, INTEGER)?;
    match v.rest {
        [x] if allowed.contains(x) => Ok(*x),
        other => {
            let expected: Vec<String> = allowed.iter().map(|a| format!("{a:02x}")).collect();
            Err(format!("{} is {} (hex), expected {}", path(name, key), hex::encode(other), expected.join(" or ")))
        }
    }
}

/// A BOOLEAN that is true (the byte 0x01, as the Secure Enclave writes it).
fn yes(dict: &mut Der<'_>, name: &str, key: &str) -> Result<(), String> {
    match value(dict, name, key, BOOLEAN)?.rest {
        [0x01] => Ok(()),
        other => Err(format!("{} is {} (hex), not true", path(name, key), hex::encode(other))),
    }
}

/// One of the ACL's three constraints (ock, osgn, okd): its encoding and its meaning.
fn constraint<'a>(
    acl: &mut Der<'a>,
    op: &str,
    ranges: &mut Vec<Range<usize>>,
) -> Result<(&'a [u8], SignConstraint), String> {
    let name = path("ed.acl", op);
    let mut entry = acl.entry("ed.acl", op)?;
    let encoded = entry.rest;
    let c = if encoded.first() == Some(&BOOLEAN) {
        match entry.read(BOOLEAN, &name)?.rest {
            [0x01] => SignConstraint::Always,
            other => return Err(format!("{name} is {} (hex), not true", hex::encode(other))),
        }
    } else {
        let mut d = entry.read(SET, &name)?;
        let c = if d.peek_key() == Some(b"cbio") {
            let bio_name = path(&name, "cbio");
            let mut bio = value(&mut d, &name, "cbio", SET)?;
            bytes(&mut bio, &bio_name, "pbioc", 16, ranges)?;
            let current_set = !bio.rest.is_empty();
            if current_set {
                bytes(&mut bio, &bio_name, "pbioh", 32, ranges)?;
            }
            bio.end(&bio_name)?;
            SignConstraint::Biometry { current_set }
        } else {
            match value(&mut d, &name, "cpo", UTF8_STRING)?.rest {
                b"DeviceOwnerAuthentication" => SignConstraint::DeviceOwnerAuthentication,
                _ => return Err(format!("{name}.cpo is not \"DeviceOwnerAuthentication\"")),
            }
        };
        d.end(&name)?;
        c
    };
    entry.end(&format!("the entry {name}"))?;
    Ok((encoded, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    type Fixture = (&'static str, AccessPolicy, Protection, &'static [u8]);

    /// The eight observed layouts, key-specific bytes zeroed (testdata/blobs/README.md).
    const FIXTURES: [Fixture; 8] = [
        (
            "none.when-unlocked",
            AccessPolicy::None,
            Protection::WhenUnlocked,
            include_bytes!("../../testdata/blobs/none.when-unlocked.der"),
        ),
        (
            "none.after-first-unlock",
            AccessPolicy::None,
            Protection::AfterFirstUnlock,
            include_bytes!("../../testdata/blobs/none.after-first-unlock.der"),
        ),
        (
            "touch-id.when-unlocked",
            AccessPolicy::TouchId,
            Protection::WhenUnlocked,
            include_bytes!("../../testdata/blobs/touch-id.when-unlocked.der"),
        ),
        (
            "touch-id.after-first-unlock",
            AccessPolicy::TouchId,
            Protection::AfterFirstUnlock,
            include_bytes!("../../testdata/blobs/touch-id.after-first-unlock.der"),
        ),
        (
            "touch-id-any.when-unlocked",
            AccessPolicy::TouchIdAny,
            Protection::WhenUnlocked,
            include_bytes!("../../testdata/blobs/touch-id-any.when-unlocked.der"),
        ),
        (
            "touch-id-any.after-first-unlock",
            AccessPolicy::TouchIdAny,
            Protection::AfterFirstUnlock,
            include_bytes!("../../testdata/blobs/touch-id-any.after-first-unlock.der"),
        ),
        (
            "user-presence.when-unlocked",
            AccessPolicy::UserPresence,
            Protection::WhenUnlocked,
            include_bytes!("../../testdata/blobs/user-presence.when-unlocked.der"),
        ),
        (
            "user-presence.after-first-unlock",
            AccessPolicy::UserPresence,
            Protection::AfterFirstUnlock,
            include_bytes!("../../testdata/blobs/user-presence.after-first-unlock.der"),
        ),
    ];

    fn fixture(name: &str) -> Vec<u8> {
        FIXTURES.iter().find(|f| f.0 == name).expect("fixture").3.to_vec()
    }

    #[test]
    fn the_observed_layouts() {
        for (name, policy, protection, blob) in FIXTURES {
            let l = check(blob).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!((l.sign.policy(), l.protection), (policy, protection), "{name}");
            let size = match policy {
                AccessPolicy::None => 2857,
                AccessPolicy::TouchId => 3102,
                AccessPolicy::TouchIdAny => 2969,
                AccessPolicy::UserPresence => 2960,
            };
            assert_eq!(blob.len(), size, "{name}");
            // The fixtures hold no key material: every key-specific byte check() finds is zero.
            assert_eq!(skeleton(blob).unwrap(), blob, "{name}");
        }
        // The two protection classes differ in the class number only.
        for policy in ["none", "touch-id", "touch-id-any", "user-presence"] {
            let (a, b) =
                (fixture(&format!("{policy}.when-unlocked")), fixture(&format!("{policy}.after-first-unlock")));
            let differ: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
            assert_eq!(differ.len(), 1, "{policy}");
        }
    }

    #[test]
    fn input_that_is_not_a_key_blob_is_refused() {
        assert!(check(b"not a key blob").is_err());
        assert!(check(&[]).is_err());
    }

    /// DER lengths: definite, in their shortest form, and at most two bytes long.
    #[test]
    fn der_lengths() {
        assert_eq!(length(&[0x05]), Some((5, 1)));
        assert_eq!(length(&[0x7f]), Some((0x7f, 1)));
        assert_eq!(length(&[0x81, 0x80]), Some((0x80, 2)));
        assert_eq!(length(&[0x82, 0x01, 0x00]), Some((0x100, 3)));
        assert_eq!(length(&[0x82, 0xff, 0xff]), Some((0xffff, 3)));
        let refused: [&[u8]; 8] = [
            &[],
            &[0x80],
            &[0x81],
            &[0x81, 0x7f],
            &[0x82, 0x01],
            &[0x82, 0x00, 0xff],
            &[0x83, 0x00, 0x01, 0x00],
            &[0xff],
        ];
        for buf in refused {
            assert_eq!(length(buf), None, "{buf:02x?}");
        }
    }

    #[test]
    fn pqse_unchecked_blobs_1_turns_the_check_off() {
        use std::ffi::OsStr;
        assert!(skips_check(Some(OsStr::new("1"))));
        for v in ["0", ""] {
            assert!(!skips_check(Some(OsStr::new(v))), "{v:?}");
        }
        assert!(!skips_check(None));
    }
}
