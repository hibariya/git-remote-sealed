//! Encryption glue: §5 — every encrypted file is a binary age v1 file,
//! encrypted to the vault's recipient set, of one listed type (`keys`).

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};

use crate::keys::{Identity, Recipient};

#[derive(Debug)]
pub enum CryptError {
    Encrypt(String),
    /// Includes authentication failure: §10 — each age file authenticates
    /// its whole plaintext on decryption.
    Decrypt(String),
}

impl fmt::Display for CryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptError::Encrypt(e) => write!(f, "age encryption failed: {e}"),
            CryptError::Decrypt(e) => write!(f, "age decryption failed: {e}"),
        }
    }
}

impl std::error::Error for CryptError {}

/// The largest age header this implementation reads, and the most
/// recipient stanzas in it (grease included). age 0.13 parses a header in
/// time that grows with the square of its size, and the header comes from
/// the host, so a host could make every fetch spin. 64 KiB holds about 40
/// post-quantum recipients (about 1.6 KiB of stanza each); FORMAT.md sets
/// no limit. The phone app that shares these vaults uses the same two
/// numbers, so neither writes a file the other refuses.
pub const MAX_HEADER_BYTES: u64 = 64 * 1024;
pub const MAX_STANZAS: usize = 64;
/// An age stanza body line is at most 64 columns; a shorter one ends the body.
const BODY_COLUMNS: usize = 64;

/// Read an age header from `input` without letting age see it first: at
/// most `MAX_HEADER_BYTES`, in age's own line grammar (a version line,
/// stanzas of `-> ` plus body lines, then the `--- ` MAC line). Returns the
/// header bytes, MAC line included; `input` is left at the payload.
fn read_header<R: BufRead>(input: &mut R) -> Result<Vec<u8>, String> {
    let mut limited = input.take(MAX_HEADER_BYTES);
    let mut header = Vec::new();
    let (mut first, mut in_body, mut stanzas) = (true, false, 0usize);
    loop {
        let start = header.len();
        let n = limited
            .read_until(b'\n', &mut header)
            .map_err(|e| e.to_string())?;
        if n == 0 || header.last() != Some(&b'\n') {
            return Err(format!(
                "age header is longer than {MAX_HEADER_BYTES} bytes or has no end"
            ));
        }
        let text = &header[start..header.len() - 1];
        if first {
            first = false; // the version line; age checks its text
        } else if text.starts_with(b"-> ") {
            stanzas += 1;
            if stanzas > MAX_STANZAS {
                return Err(format!(
                    "age header has more than {MAX_STANZAS} recipient stanzas"
                ));
            }
            in_body = true;
        } else if text.starts_with(b"--- ") {
            return Ok(header);
        } else if !in_body {
            return Err("age header has a line outside any stanza".into());
        } else if text.len() > BODY_COLUMNS {
            return Err(format!(
                "age header has a stanza line wider than {BODY_COLUMNS} columns"
            ));
        } else if text.len() < BODY_COLUMNS {
            in_body = false;
        }
    }
}

/// A writer refuses a file its own reader would refuse: too many
/// recipients for one header.
fn check_written_header(prefix: &[u8]) -> Result<(), CryptError> {
    read_header(&mut &prefix[..])
        .map(|_| ())
        .map_err(|e| CryptError::Encrypt(format!("too many recipients for one file: {e}")))
}

/// Encrypt `plaintext` to the recipient set (§5: one or more recipients,
/// binary age v1 output).
pub fn encrypt(recipients: &[Recipient], plaintext: &[u8]) -> Result<Vec<u8>, CryptError> {
    let encryptor = age::Encryptor::with_recipients(recipients.iter().map(Recipient::as_age))
        .map_err(|e| CryptError::Encrypt(e.to_string()))?;
    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(|e| CryptError::Encrypt(e.to_string()))?;
    writer
        .write_all(plaintext)
        .map_err(|e| CryptError::Encrypt(e.to_string()))?;
    writer
        .finish()
        .map_err(|e| CryptError::Encrypt(e.to_string()))?;
    check_written_header(&ciphertext)?;
    Ok(ciphertext)
}

/// Passes bytes through to `inner` and keeps the first ones: enough to
/// check the header a streaming encrypt wrote.
struct HeaderTap<W> {
    inner: W,
    prefix: Vec<u8>,
}

impl<W: Write> Write for HeaderTap<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        let room = (MAX_HEADER_BYTES as usize + 1).saturating_sub(self.prefix.len());
        self.prefix.extend_from_slice(&buf[..n.min(room)]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming encrypt: `input` to `output` without holding either side in
/// memory (bundles can be large; the writer streams `git bundle` output
/// through age into a scratch file). Returns the plaintext byte count and
/// hands the output writer back so the caller can finish whatever it was
/// wrapping (e.g. a digest).
pub fn encrypt_stream<R: Read, W: Write>(
    recipients: &[Recipient],
    mut input: R,
    output: W,
) -> Result<(u64, W), CryptError> {
    let encryptor = age::Encryptor::with_recipients(recipients.iter().map(Recipient::as_age))
        .map_err(|e| CryptError::Encrypt(e.to_string()))?;
    let tap = HeaderTap {
        inner: output,
        prefix: Vec::new(),
    };
    let mut writer = encryptor
        .wrap_output(tap)
        .map_err(|e| CryptError::Encrypt(e.to_string()))?;
    let n =
        std::io::copy(&mut input, &mut writer).map_err(|e| CryptError::Encrypt(e.to_string()))?;
    let tap = writer
        .finish()
        .map_err(|e| CryptError::Encrypt(e.to_string()))?;
    check_written_header(&tap.prefix)?;
    Ok((n, tap.inner))
}

pub use crate::keys::{PQ_TAG, X25519_TAG};

/// What an age header's recipient stanzas say about who can open the
/// file: one count per stanza type (the tag after `-> `), grease excluded
/// (see `header_stanzas`). The header is plaintext by design (that is
/// what lets a recipient find its own stanza), so this needs no identity.
///
/// Counting by type rather than "X25519 vs. the rest" is what lets the §5
/// check reject a stanza of a type nobody declared, and what the version
/// rules read: a version 3 header has `mlkem768x25519` stanzas only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderStanzas {
    /// tag -> number of stanzas with that tag.
    pub by_type: BTreeMap<String, usize>,
}

impl HeaderStanzas {
    fn add(&mut self, tag: &str) {
        *self.by_type.entry(tag.to_owned()).or_insert(0) += 1;
    }

    /// Every recipient stanza, whatever its type.
    pub fn total(&self) -> usize {
        self.by_type.values().sum()
    }
}

/// One "N <type> key(s)" per stanza type, listed types by name ("2
/// X25519 key(s)", "3 post-quantum key(s)"), others by tag ("1 scrypt
/// stanza(s)"); "no recipient stanza" when there is none.
impl fmt::Display for HeaderStanzas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.by_type.is_empty() {
            return write!(f, "no recipient stanza");
        }
        let parts: Vec<String> = self
            .by_type
            .iter()
            .map(|(tag, n)| match crate::keys::Kind::of_tag(tag) {
                Some(crate::keys::Kind::X25519) => format!("{n} X25519 key(s)"),
                Some(crate::keys::Kind::Pq) => format!("{n} post-quantum key(s)"),
                None => format!("{n} {tag} stanza(s)"),
            })
            .collect();
        write!(f, "{}", parts.join(" and "))
    }
}

/// The stanza tag a `recipient` line's key type corresponds to, when this
/// implementation recognizes the type (§5). `None` for a type it cannot
/// tell apart (a plugin recipient): its stanzas are not comparable.
pub fn recipient_tag(recipient: &str) -> Option<&'static str> {
    use std::str::FromStr;
    Recipient::from_str(recipient)
        .ok()
        .map(|r| r.kind().stanza_tag())
}

/// §5: the stanzas a set of `recipient` lines calls for, by type — or
/// `None` when a line is of a type this implementation does not recognize
/// (the check does not apply then).
pub fn declared_stanzas<'a, I>(recipients: I) -> Option<HeaderStanzas>
where
    I: IntoIterator<Item = &'a String>,
{
    let mut counts = HeaderStanzas::default();
    for r in recipients {
        counts.add(recipient_tag(r)?);
    }
    Some(counts)
}

/// §5 declared-vs-actual: count the recipient stanzas in an age file's
/// header, by type.
///
/// Counting every `-> ` line would be wrong, and the reason is not obvious
/// from the spec: age writes a random **grease** stanza into some headers
/// on purpose, so that parsers cannot assume they know every stanza type.
/// A grease stanza is not a recipient, so it is skipped. Documented
/// choice: grease is recognized by the `-grease` tag suffix the age
/// crate (rage) emits; a plugin stanza is `-> <plugin-name> ...`, shape-
/// identical otherwise, so no stronger rule exists. Every file this
/// implementation reads was written by the age crate or by an
/// implementation of this format, and neither produces a non-grease
/// stanza with that suffix.
///
/// `None` when the bytes are not an age file we recognize (or the header
/// is truncated); callers treat that as "cannot tell".
pub fn header_stanzas(ciphertext: &[u8]) -> Option<HeaderStanzas> {
    let mut lines = ciphertext.split(|b| *b == b'\n');
    let first = lines.next()?;
    if !first.starts_with(b"age-encryption.org/") {
        return None;
    }
    let mut counts = HeaderStanzas::default();
    for line in lines {
        if line.starts_with(b"---") {
            return Some(counts);
        }
        let Some(stanza) = line.strip_prefix(b"-> ") else {
            continue; // a stanza body line
        };
        let tag = stanza.split(|b| *b == b' ').next().unwrap_or_default();
        if !tag.ends_with(b"-grease") {
            counts.add(&String::from_utf8_lossy(tag));
        }
    }
    None // no MAC line: truncated header, not something to reason about
}

/// Every recipient stanza of an age file's header, whatever its type
/// (`header_stanzas`): how many keys it is encrypted to.
pub fn recipient_count(ciphertext: &[u8]) -> Option<usize> {
    header_stanzas(ciphertext).map(|h| h.total())
}

/// Decrypt with any of the given identities.
pub fn decrypt(identities: &[Identity], ciphertext: &[u8]) -> Result<Vec<u8>, CryptError> {
    let mut plaintext = Vec::new();
    decrypt_stream(identities, ciphertext, &mut plaintext)?;
    Ok(plaintext)
}

/// Streaming decrypt: `input` to `output` without holding the plaintext in
/// memory (bundles can be large; §6.5's reassembly/apply path streams).
/// Returns the plaintext byte count. Authentication is still whole-file:
/// age fails loudly before `output` is complete if the ciphertext was
/// tampered with, so callers MUST treat an error as "discard the output",
/// never as a partial success.
///
/// The header is checked against `MAX_HEADER_BYTES` / `MAX_STANZAS` before
/// age parses it, and age gets its buffered parser: `Decryptor::new`
/// re-parses the header from its start for every chunk it reads.
pub fn decrypt_stream<R: Read, W: Write>(
    identities: &[Identity],
    input: R,
    output: &mut W,
) -> Result<u64, CryptError> {
    let mut input = BufReader::new(input);
    let header = read_header(&mut input).map_err(CryptError::Decrypt)?;
    let input = BufReader::new(std::io::Cursor::new(header).chain(input));
    let decryptor =
        age::Decryptor::new_buffered(input).map_err(|e| CryptError::Decrypt(e.to_string()))?;
    let mut reader = decryptor
        .decrypt(identities.iter().map(Identity::as_age))
        .map_err(|e| CryptError::Decrypt(e.to_string()))?;
    std::io::copy(&mut reader, output).map_err(|e| CryptError::Decrypt(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_count_matches_the_number_encrypted_to() {
        for n in 1..=4usize {
            let ids: Vec<Identity> = (0..n).map(|_| Identity::generate_x25519()).collect();
            let rcpts: Vec<Recipient> = ids.iter().map(Identity::to_public).collect();
            let ct = encrypt(&rcpts, b"hello").expect("encrypt");
            assert_eq!(recipient_count(&ct), Some(n), "for {n} recipients");
        }
        assert_eq!(recipient_count(b"not an age file"), None);

        // The grease stanza age sprinkles into headers must not be counted:
        // it is random, so counting it makes the §5 check fail at random.
        let greased: &[u8] = b"age-encryption.org/v1\n-> X25519 aaaa\nbbbb\n-> <+=V!r-grease *pYpm6zm pr\n\n--- mac\n";
        assert_eq!(recipient_count(greased), Some(1));
        let h = header_stanzas(greased).expect("readable header");
        assert_eq!(h.total(), 1);
        assert_eq!(h.to_string(), "1 X25519 key(s)");
        assert_eq!(HeaderStanzas::default().to_string(), "no recipient stanza");
        // A non-X25519 recipient (passphrase, plugin) is counted under its
        // own tag: the §5 check compares by type.
        let mixed: &[u8] = b"age-encryption.org/v1\n-> X25519 aaaa\nbbbb\n-> scrypt cccc 18\ndddd\n-> piv-p256 eeee\nffff\n--- mac\n";
        let h = header_stanzas(mixed).expect("readable header");
        assert_eq!((h.by_type[X25519_TAG], h.total()), (1, 3));
        assert_eq!(h.by_type["scrypt"], 1);
        assert_eq!(h.by_type["piv-p256"], 1);
        assert_eq!(
            h.to_string(),
            "1 X25519 key(s) and 1 piv-p256 stanza(s) and 1 scrypt stanza(s)"
        );
        assert_eq!(
            header_stanzas(b"age-encryption.org/v1\n-> X25519 a\n"),
            None
        );
    }

    #[test]
    fn declared_stanzas_follow_the_recipient_types() {
        // §5: what the `recipient` lines call for, by type; a type this
        // implementation cannot classify makes the set incomparable.
        let a = Identity::generate_x25519().to_public().to_string();
        let b = Identity::generate_x25519().to_public().to_string();
        let d = declared_stanzas([&a, &b]).expect("two X25519 lines");
        assert_eq!(
            d.by_type,
            [(X25519_TAG.to_owned(), 2)].into_iter().collect()
        );
        assert_eq!(recipient_tag(&a), Some(X25519_TAG));
        assert_eq!(recipient_tag("age1yubikey1qwerty"), None);
        let pq = Identity::generate_pq().to_public().to_string();
        assert_eq!(recipient_tag(&pq), Some(PQ_TAG));
        assert_eq!(
            declared_stanzas([&a, &"age1yubikey1qwerty".to_owned()]),
            None
        );
        assert_eq!(declared_stanzas([]), Some(HeaderStanzas::default()));
    }

    #[test]
    fn round_trips_to_multiple_recipients() {
        // §5: all files encrypted to the recipient set; any identity opens.
        let id_a = Identity::generate_x25519();
        let id_b = Identity::generate_x25519();
        let recipients = vec![id_a.to_public(), id_b.to_public()];
        let ciphertext = encrypt(&recipients, b"# v2 git bundle\n").expect("encrypts");
        assert_ne!(&ciphertext, b"# v2 git bundle\n");
        for id in [&id_a, &id_b] {
            let plaintext = decrypt(std::slice::from_ref(id), &ciphertext).expect("decrypts");
            assert_eq!(plaintext, b"# v2 git bundle\n");
        }
    }

    #[test]
    fn wrong_identity_fails() {
        let id = Identity::generate_x25519();
        let other = Identity::generate_x25519();
        let ciphertext = encrypt(&[id.to_public()], b"secret").expect("encrypts");
        assert!(decrypt(&[other], &ciphertext).is_err());
    }

    #[test]
    fn decrypt_stream_round_trips_and_reports_length() {
        let id = Identity::generate_x25519();
        let payload = vec![0xa5u8; 300_000]; // spans several age STREAM chunks
        let ciphertext = encrypt(&[id.to_public()], &payload).expect("encrypts");
        let mut out = Vec::new();
        let n = decrypt_stream(&[id], ciphertext.as_slice(), &mut out).expect("decrypts");
        assert_eq!(n, payload.len() as u64);
        assert_eq!(out, payload);
    }

    #[test]
    fn encrypt_stream_round_trips() {
        let id = Identity::generate_x25519();
        let payload = vec![0x5au8; 200_000];
        let (n, cipher) =
            encrypt_stream(&[id.to_public()], payload.as_slice(), Vec::new()).expect("encrypts");
        assert_eq!(n, payload.len() as u64);
        assert_eq!(decrypt(&[id], &cipher).expect("decrypts"), payload);
    }

    #[test]
    fn tampered_ciphertext_fails_loudly() {
        // §10: the age file authenticates its whole plaintext on decryption.
        let id = Identity::generate_x25519();
        let mut ciphertext = encrypt(&[id.to_public()], b"payload bytes").expect("encrypts");
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 0x01;
        assert!(decrypt(&[id], &ciphertext).is_err());
    }
}

#[cfg(test)]
mod pq_tests {
    use super::*;

    #[test]
    fn post_quantum_headers_carry_only_their_own_tag_besides_grease() {
        // Version 3's stanza rule fails closed on any tag it does not know
        // (§5), so a stanza age adds at random would make reads fail at
        // random. age 0.13 adds one grease stanza to every header; the
        // count skips it. Many encryptions, to meet the random tags.
        let ids: Vec<Identity> = (0..2).map(|_| Identity::generate_pq()).collect();
        let rcpts: Vec<Recipient> = ids.iter().map(Identity::to_public).collect();
        for _ in 0..300 {
            let ct = encrypt(&rcpts, b"m").expect("encrypt");
            let h = header_stanzas(&ct).expect("readable header");
            assert_eq!(
                h.by_type,
                [(PQ_TAG.to_owned(), 2)].into_iter().collect(),
                "{h}"
            );
        }
        let pt = decrypt(&ids[1..], &encrypt(&rcpts, b"m").expect("encrypt")).expect("decrypt");
        assert_eq!(pt, b"m");
        assert_eq!(
            header_stanzas(&encrypt(&rcpts, b"m").expect("encrypt"))
                .expect("header")
                .to_string(),
            "2 post-quantum key(s)"
        );
    }

    fn decrypt_err(ct: &[u8]) -> String {
        let id = Identity::generate_pq();
        decrypt(std::slice::from_ref(&id), ct)
            .expect_err("refused")
            .to_string()
    }

    #[test]
    fn a_huge_junk_header_is_refused_before_age_parses_it() {
        // Unchecked, age 0.13 needs minutes to hours for this (quadratic),
        // and the header comes from the host.
        let mut junk = b"age-encryption.org/v1\n".to_vec();
        while junk.len() < 1 << 20 {
            junk.extend_from_slice(b"-> junk a\nYWJj\n");
        }
        junk.extend_from_slice(b"--- AAAA\n");
        let started = std::time::Instant::now();
        let e = decrypt_err(&junk);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(e.contains("more than 64 recipient stanzas"), "{e}");

        // Few stanzas, but no end within the cap.
        let long = [
            b"age-encryption.org/v1\n-> X25519 a\n".to_vec(),
            vec![b'A'; 70_000],
            b"\n--- AAAA\n".to_vec(),
        ]
        .concat();
        let e = decrypt_err(&long);
        assert!(e.contains("longer than 65536 bytes"), "{e}");
    }

    #[test]
    fn the_worst_headers_under_the_cap_parse_fast() {
        // Shapes the cap lets through, each just under it. The unbuffered
        // parser took 0.7 to 2.8 s on these in a release build.
        let head = b"age-encryption.org/v1\n".to_vec();
        let mut long_args = head.clone();
        long_args.extend_from_slice(b"-> x");
        while long_args.len() < 60_000 {
            long_args.extend_from_slice(b" a");
        }
        long_args.extend_from_slice(b"\nYWJj\n--- AAAA\n");
        let mut long_body = head.clone();
        long_body.extend_from_slice(b"-> x a\n");
        while long_body.len() < 64_500 {
            long_body.extend_from_slice(&[b'A'; 64]);
            long_body.push(b'\n');
        }
        long_body.extend_from_slice(b"YWJj\n--- AAAA\n");
        let mut many_args = head;
        for _ in 0..64 {
            many_args.extend_from_slice(b"-> x");
            for _ in 0..450 {
                many_args.extend_from_slice(b" a");
            }
            many_args.extend_from_slice(b"\nYWJj\n");
        }
        many_args.extend_from_slice(b"--- AAAA\n");
        for (name, ct) in [
            ("args", long_args),
            ("body", long_body),
            ("many", many_args),
        ] {
            let started = std::time::Instant::now();
            decrypt_err(&ct);
            let took = started.elapsed();
            // Debug build, measured on 2026-12-05: the buffered parser took
            // up to 1 s here and 2.4 s on a CI runner; the unbuffered one
            // took 68 to 112 s per shape. 20 s keeps a wide gap both ways.
            assert!(
                took < std::time::Duration::from_secs(20),
                "{name}: {took:?}"
            );
        }
    }

    #[test]
    fn junk_of_short_lines_stops_at_its_first_line() {
        let mut junk = b"age-encryption.org/v1\n-> x aaaa\nYWJj\n".to_vec();
        while junk.len() < 65_000 {
            junk.extend_from_slice(b"A\n");
        }
        junk.extend_from_slice(b"--- AAAA\n");
        let started = std::time::Instant::now();
        let e = decrypt_err(&junk);
        assert!(started.elapsed() < std::time::Duration::from_millis(100));
        assert!(e.contains("outside any stanza"), "{e}");
    }

    #[test]
    fn the_writer_refuses_a_set_the_reader_would_refuse() {
        // One grease stanza comes on top, so 63 classic keys sit on the
        // edge; 60 always fit and 64 never do. Both encrypt paths check.
        let ids: Vec<Identity> = (0..64).map(|_| Identity::generate_x25519()).collect();
        let rcpts: Vec<Recipient> = ids.iter().map(Identity::to_public).collect();
        let ct = encrypt(&rcpts[..60], b"x").expect("60 fit");
        assert_eq!(decrypt(&ids[59..60], &ct).expect("decrypt"), b"x");
        let e = encrypt(&rcpts, b"x").expect_err("64 do not").to_string();
        assert!(e.contains("too many recipients"), "{e}");
        let e = encrypt_stream(&rcpts, &b"x"[..], Vec::new())
            .expect_err("64 do not, streaming either")
            .to_string();
        assert!(e.contains("too many recipients"), "{e}");
    }

    #[test]
    fn forty_post_quantum_recipients_fit_under_the_cap() {
        let ids: Vec<Identity> = (0..40).map(|_| Identity::generate_pq()).collect();
        let rcpts: Vec<Recipient> = ids.iter().map(Identity::to_public).collect();
        let (_, ct) = encrypt_stream(&rcpts, &b"many devices"[..], Vec::new()).expect("fits");
        let mut out = Vec::new();
        decrypt_stream(&ids[39..], &ct[..], &mut out).expect("decrypt");
        assert_eq!(out, b"many devices");
    }
}
