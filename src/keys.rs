//! The recipient types of FORMAT.md §5, and the one place this crate names
//! an age key type.
//!
//! age 0.13 deprecates its X25519 types ("not safe against future
//! cryptographically-relevant quantum computers"). Existing vaults are
//! X25519, so this crate keeps using them, and the deprecation is allowed
//! here and nowhere else: everything outside this module goes through
//! `Recipient` and `Identity` below.
#![allow(deprecated)]

use std::fmt;
use std::str::FromStr;

use age::secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};

/// A listed recipient type (§5's table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// `age1…`, stanza `X25519`: classic, version 2.
    X25519,
    /// `age1pq1…`, stanza `mlkem768x25519`: the ML-KEM-768 + X25519
    /// hybrid, post-quantum, version 3.
    Pq,
}

/// The stanza tag of an X25519 recipient (`-> X25519 ...`).
pub const X25519_TAG: &str = "X25519";
/// The stanza tag of a post-quantum hybrid recipient.
pub const PQ_TAG: &str = "mlkem768x25519";

impl Kind {
    /// The one format version this type is valid for (§5's Versions column).
    pub fn version(self) -> u64 {
        match self {
            Kind::X25519 => 2,
            Kind::Pq => 3,
        }
    }

    /// The type a version's sets are made of.
    pub fn for_version(version: u64) -> Option<Kind> {
        match version {
            2 => Some(Kind::X25519),
            3 => Some(Kind::Pq),
            _ => None,
        }
    }

    /// The stanza tag of this type in an age header.
    pub fn stanza_tag(self) -> &'static str {
        match self {
            Kind::X25519 => X25519_TAG,
            Kind::Pq => PQ_TAG,
        }
    }

    /// The type a stanza tag belongs to, if it is a listed one.
    pub fn of_tag(tag: &str) -> Option<Kind> {
        match tag {
            X25519_TAG => Some(Kind::X25519),
            PQ_TAG => Some(Kind::Pq),
            _ => None,
        }
    }

    /// What people read: "classic (X25519)" or "post-quantum (ML-KEM-768 + X25519)".
    pub fn describe(self) -> &'static str {
        match self {
            Kind::X25519 => "classic (X25519)",
            Kind::Pq => "post-quantum (ML-KEM-768 + X25519)",
        }
    }
}

/// An age recipient of a listed type (§5): the public half of a key.
#[derive(Clone, PartialEq, Eq)]
pub enum Recipient {
    X25519(age::x25519::Recipient),
    Pq(age::pq::Recipient),
}

impl Recipient {
    pub fn kind(&self) -> Kind {
        match self {
            Recipient::X25519(_) => Kind::X25519,
            Recipient::Pq(_) => Kind::Pq,
        }
    }

    /// For age's encryptor.
    pub fn as_age(&self) -> &dyn age::Recipient {
        match self {
            Recipient::X25519(r) => r,
            Recipient::Pq(r) => r,
        }
    }

    /// §5's fingerprint of this recipient.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.to_string())
    }
}

/// §5: a `recipient` value's type is found by parsing it as age does, not
/// by its prefix.
impl FromStr for Recipient {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(r) = age::x25519::Recipient::from_str(s) {
            return Ok(Recipient::X25519(r));
        }
        match age::pq::Recipient::from_str(s) {
            Ok(r) => Ok(Recipient::Pq(r)),
            Err(e) => Err(if s.starts_with("age1pq1") {
                e.to_owned()
            } else {
                "not an X25519 or post-quantum age recipient".to_owned()
            }),
        }
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Recipient::X25519(r) => write!(f, "{r}"),
            Recipient::Pq(r) => write!(f, "{r}"),
        }
    }
}

/// Never the whole key: a post-quantum one is about 1,960 characters.
impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Recipient({:?}, {})", self.kind(), self.fingerprint())
    }
}

/// An age identity of a listed type: the secret half of a key.
#[derive(Clone)]
pub enum Identity {
    X25519(age::x25519::Identity),
    Pq(age::pq::Identity),
}

impl Identity {
    /// A new post-quantum identity (`keygen`).
    pub fn generate_pq() -> Identity {
        Identity::Pq(age::pq::Identity::generate())
    }

    /// A new classic identity. Only tests and the migration path need one;
    /// this tool never offers to make one (`keygen` is post-quantum only).
    pub fn generate_x25519() -> Identity {
        Identity::X25519(age::x25519::Identity::generate())
    }

    pub fn kind(&self) -> Kind {
        match self {
            Identity::X25519(_) => Kind::X25519,
            Identity::Pq(_) => Kind::Pq,
        }
    }

    pub fn to_public(&self) -> Recipient {
        match self {
            Identity::X25519(i) => Recipient::X25519(i.to_public()),
            Identity::Pq(i) => Recipient::Pq(i.to_public()),
        }
    }

    /// The secret key line (`AGE-SECRET-KEY-1…` / `AGE-SECRET-KEY-PQ-1…`).
    pub fn to_secret_string(&self) -> SecretString {
        match self {
            Identity::X25519(i) => i.to_string(),
            Identity::Pq(i) => i.to_string(),
        }
    }

    /// For age's decryptor.
    pub fn as_age(&self) -> &dyn age::Identity {
        match self {
            Identity::X25519(i) => i,
            Identity::Pq(i) => i,
        }
    }
}

impl FromStr for Identity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(i) = age::x25519::Identity::from_str(s) {
            return Ok(Identity::X25519(i));
        }
        match age::pq::Identity::from_str(s) {
            Ok(i) => Ok(Identity::Pq(i)),
            Err(e) => Err(if s.starts_with("AGE-SECRET-KEY-PQ-") {
                e.to_owned()
            } else {
                "not an X25519 or post-quantum age secret key".to_owned()
            }),
        }
    }
}

/// Never the secret.
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Identity({:?}, {})",
            self.kind(),
            self.to_public().fingerprint()
        )
    }
}

/// The secret line as text, for writing an identity file.
pub fn expose(secret: &SecretString) -> &str {
    secret.expose_secret()
}

/// §5's fingerprint: the first 16 characters of the lowercase RFC 4648
/// base32 (no padding) of SHA-256 over the recipient string's ASCII bytes,
/// in four groups of four joined by `-`.
pub fn fingerprint(recipient: &str) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let digest = Sha256::digest(recipient.as_bytes());
    let mut chars = String::with_capacity(16);
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in digest.iter() {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 && chars.len() < 16 {
            bits -= 5;
            chars.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
        if chars.len() == 16 {
            break;
        }
        buf &= (1 << bits) - 1;
    }
    format!(
        "{}-{}-{}-{}",
        &chars[0..4],
        &chars[4..8],
        &chars[8..12],
        &chars[12..16]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The post-quantum test recipient of the age crate 0.13.0
    /// (`TEST_RECIPIENT` in `src/native/pq.rs`), FORMAT.md §5's second vector.
    const AGE_PQ_TEST_RECIPIENT: &str =
        include_str!("../tests/fixtures/age-0.13.0-pq-test-recipient.txt");

    #[test]
    fn fingerprint_test_vectors() {
        // FORMAT.md §5.
        assert_eq!(
            fingerprint("age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa"),
            "4zu2-5bpd-dbli-e2kh"
        );
        let pq = AGE_PQ_TEST_RECIPIENT.trim();
        assert!(pq.starts_with("age1pq1x34nzsvr0rxjs"));
        assert_eq!(fingerprint(pq), "uci5-27qo-5hlc-w5ix");
        let parsed = Recipient::from_str(pq).expect("the age test recipient parses");
        assert_eq!(parsed.kind(), Kind::Pq);
        assert_eq!(parsed.fingerprint(), "uci5-27qo-5hlc-w5ix");
    }

    #[test]
    fn types_are_found_by_parsing() {
        let classic = Identity::generate_x25519();
        let pq = Identity::generate_pq();
        for (id, kind) in [(&classic, Kind::X25519), (&pq, Kind::Pq)] {
            assert_eq!(id.kind(), kind);
            let public = id.to_public();
            assert_eq!(public.kind(), kind);
            let round = Recipient::from_str(&public.to_string()).expect("parses");
            assert_eq!(round, public);
            let secret = Identity::from_str(expose(&id.to_secret_string())).expect("parses");
            assert_eq!(secret.to_public(), public);
            assert_eq!(Kind::of_tag(kind.stanza_tag()), Some(kind));
            assert_eq!(Kind::for_version(kind.version()), Some(kind));
        }
        assert!(Recipient::from_str("age1yubikey1qwerty").is_err());
        assert!(Recipient::from_str("age1pq1notakey").is_err());
        assert!(Identity::from_str("AGE-SECRET-KEY-PQ-1NOTAKEY").is_err());
        assert_eq!(Kind::of_tag("scrypt"), None);
        assert_eq!(Kind::for_version(4), None);
    }

    #[test]
    fn debug_never_shows_the_key() {
        let id = Identity::generate_pq();
        let secret = expose(&id.to_secret_string()).to_owned();
        let public = id.to_public().to_string();
        let shown = format!("{id:?} {:?}", id.to_public());
        assert!(
            !shown.contains(&secret) && !shown.contains(&public),
            "{shown}"
        );
    }
}
