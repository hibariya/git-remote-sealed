//! Format version 3 (FORMAT.md §5, §9.3, §10) end to end: post-quantum
//! vaults written and read through real `git push` / `git fetch` and the
//! subcommands, and the forgeries `spec/protocol.qnt` names (README,
//! "Format version 3"), each planted by hand the way a forger holding a
//! broken classic key would build it.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use sealed::crypt::{self, PQ_TAG};
use sealed::keys::{Identity, Recipient};
use sealed::manifest::{Manifest, ObjectFormat};

fn rev(repo: &Path, r: &str) -> String {
    git(repo, &["rev-parse", "--verify", r]).trim().to_owned()
}

fn stdout_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Two devices, A and B, on one vault, moved from classic keys to
/// post-quantum ones the way the rekey ADR describes: both had classic
/// keys, both ran keygen (here: an appended post-quantum identity), and A
/// rekeyed with B's new key.
struct Migrated {
    scratch: PathBuf,
    remote: VaultRemote,
    a_classic: Identity,
    b_classic: Identity,
    a_pq: Identity,
    b_pq: Identity,
    id_a: PathBuf,
    id_b: PathBuf,
    src_a: SourceRepo,
    clone_b: PathBuf,
    /// What `rekey` printed.
    rekey_out: String,
}

impl Migrated {
    fn new(tag: &str) -> Migrated {
        let scratch = scratch(tag);
        let remote = VaultRemote::init(scratch.join("vault.git"));
        let (a_classic, b_classic) = (Identity::generate_x25519(), Identity::generate_x25519());
        let id_a = identities_file(&scratch, "a.txt", &[&a_classic]);
        let id_b = identities_file(&scratch, "b.txt", &[&b_classic]);
        let src_a = SourceRepo::init_on(scratch.join("a"), "sha1", "main");
        src_a.add_remote("origin", &remote.sealed_url());
        src_a.commit_file("note.md", "one\n", "first");
        let push = sealed_git(&src_a.dir, &["push", "-q", "origin", "main"], &id_a, &[]);
        assert_ok(&push, "init push");
        let enroll = cli(
            &src_a.dir,
            &id_a,
            &["enroll", &b_classic.to_public().to_string(), "origin"],
        );
        assert_ok(&enroll, "enroll b");
        let clone = sealed_git(
            &scratch,
            &["clone", "-q", &remote.sealed_url(), "b"],
            &id_b,
            &[],
        );
        assert_ok(&clone, "clone as b");

        // keygen on each device: the post-quantum key joins the classic one.
        let (a_pq, b_pq) = (Identity::generate_pq(), Identity::generate_pq());
        identities_file(&scratch, "a.txt", &[&a_classic, &a_pq]);
        identities_file(&scratch, "b.txt", &[&b_classic, &b_pq]);
        let b_key = scratch.join("b-pq.pub");
        std::fs::write(&b_key, format!("# b\n{}\n", b_pq.to_public())).expect("write key");

        let rekey = cli(
            &src_a.dir,
            &id_a,
            &[
                "rekey",
                "--apply",
                b_key.to_str().expect("utf8"),
                "--remote",
                "origin",
            ],
        );
        assert_ok(&rekey, "rekey --apply");
        Migrated {
            clone_b: scratch.join("b"),
            scratch,
            remote,
            a_classic,
            b_classic,
            a_pq,
            b_pq,
            id_a,
            id_b,
            src_a,
            rekey_out: stdout_of(&rekey),
        }
    }

    fn manifest(&self) -> Manifest {
        self.remote.manifest("main", &self.a_pq)
    }

    fn fetch_a(&self, remote: &str) -> std::process::Output {
        sealed_git(&self.src_a.dir, &["fetch", "-q", remote], &self.id_a, &[])
    }

    /// The pin line `info` prints for A.
    fn pinned_a(&self) -> String {
        let out = cli(&self.src_a.dir, &self.id_a, &["info", "origin"]);
        stdout_of(&out)
            .lines()
            .find(|l| l.starts_with("pinned:"))
            .expect("a pin")
            .to_owned()
    }

    /// The forger's generation, built on what the real tip shows: the same
    /// vault identity and refs, a counter above it, a fresh `-full` bundle.
    /// `stanzas` are the keys it can encrypt to (a broken classic key);
    /// `declared` the `recipient` lines it writes; `format` the version it
    /// claims. Published as the new tip.
    fn forge(&self, format: u64, stanzas: &[Recipient], declared: &[String]) {
        let real = self.manifest();
        forge_on(
            &self.remote,
            &self.src_a,
            &real,
            format,
            stanzas,
            declared,
            &self.scratch,
        );
    }
}

/// age refuses to encrypt to recipients whose labels differ (a
/// post-quantum one next to an X25519 one). A forger writes bytes and is
/// bound by no such rule: this drops the labels, so any mix goes out.
struct NoLabels<'a>(&'a dyn age::Recipient);

impl age::Recipient for NoLabels<'_> {
    fn wrap_file_key(
        &self,
        file_key: &age_core::format::FileKey,
    ) -> Result<
        (
            Vec<age_core::format::Stanza>,
            std::collections::HashSet<String>,
        ),
        age::EncryptError,
    > {
        let (stanzas, _labels) = self.0.wrap_file_key(file_key)?;
        Ok((stanzas, Default::default()))
    }
}

fn forger_encrypt(stanzas: &[Recipient], plaintext: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let wrapped: Vec<NoLabels> = stanzas.iter().map(|r| NoLabels(r.as_age())).collect();
    let encryptor =
        age::Encryptor::with_recipients(wrapped.iter().map(|r| r as &dyn age::Recipient))
            .expect("recipients");
    let mut out = Vec::new();
    let mut w = encryptor.wrap_output(&mut out).expect("wrap");
    w.write_all(plaintext).expect("write");
    w.finish().expect("finish");
    out
}

fn forge_on(
    remote: &VaultRemote,
    src: &SourceRepo,
    real: &Manifest,
    format: u64,
    stanzas: &[Recipient],
    declared: &[String],
    scratch: &Path,
) {
    let bundle = src.bundle(&scratch.join("forged.bundle"), &["--all"]);
    let seq = real.seqfloor + 1;
    let cipher = forger_encrypt(stanzas, &bundle);
    let name = sealed::names::BundleName::new(seq, true, None).expect("name");
    let mut files = vec![(name.to_string(), cipher.clone())];
    add_hint_version(&mut files, format);
    let m = Manifest {
        format,
        object_format: ObjectFormat::Sha1,
        vault_id: real.vault_id.clone(),
        counter: real.counter + 10,
        seqfloor: seq,
        recipients: declared.iter().cloned().collect(),
        bundles: [(
            seq,
            sealed::manifest::BundleRecord {
                seq,
                full: true,
                digest: sealed::sha256_hex(&cipher),
                chunks: None,
            },
        )]
        .into_iter()
        .collect(),
        head: real.head.clone(),
        refs: real.refs.clone(),
    };
    let text = m.to_text().expect("serializable manifest");
    files.push((
        "sealed-manifest.age".into(),
        forger_encrypt(stanzas, text.as_bytes()),
    ));
    remote.commit(&files, "main");
}

// ===================== §9.3: the move =====================

#[test]
fn rekey_moves_a_vault_to_version_3_and_both_devices_keep_working() {
    let mx = Migrated::new("pq-rekey");
    // The plan came first, by fingerprint.
    let text = &mx.rekey_out;
    assert!(
        text.contains(
            "version 2, classic (X25519) -> version 3, post-quantum (ML-KEM-768 + X25519)"
        ),
        "{text}"
    );
    assert!(text.contains("remove 2 key(s)"), "{text}");
    assert!(text.contains("add 2 key(s)"), "{text}");
    assert!(
        text.contains(&format!(
            "{}  post-quantum (this device)",
            mx.a_pq.to_public().fingerprint()
        )),
        "{text}"
    );
    assert!(
        text.contains("generations written before this stay version 2"),
        "{text}"
    );
    assert!(!text.contains(&mx.b_pq.to_public().to_string()), "{text}");

    // §5: version 3, post-quantum lines only, hint to match, and every file
    // encrypted to post-quantum stanzas only.
    let m = mx.manifest();
    assert_eq!(m.format, 3);
    let mut expected = vec![
        mx.a_pq.to_public().to_string(),
        mx.b_pq.to_public().to_string(),
    ];
    expected.sort();
    assert_eq!(m.recipients.iter().cloned().collect::<Vec<_>>(), expected);
    assert_eq!(mx.remote.file_bytes("main", "sealed-format"), b"3\n");
    for name in mx.remote.files("main") {
        if name != "sealed-format" {
            let h = crypt::header_stanzas(&mx.remote.file_bytes("main", &name)).expect("header");
            assert_eq!(
                h.by_type,
                [(PQ_TAG.to_owned(), 2)].into_iter().collect(),
                "{name}"
            );
        }
    }

    // B reads it with its new key.
    let out = sealed_git(&mx.clone_b, &["fetch", "-q", "origin"], &mx.id_b, &[]);
    assert_ok(&out, "b fetches the rekeyed vault");
    // A push keeps the version (§5), and B reads it.
    let c2 = mx.src_a.commit_file("note.md", "two\n", "second");
    assert_ok(
        &sealed_git(
            &mx.src_a.dir,
            &["push", "-q", "origin", "main"],
            &mx.id_a,
            &[],
        ),
        "push to version 3",
    );
    let m = mx.manifest();
    assert_eq!(
        (m.format, m.refs["refs/heads/main"].as_str()),
        (3, c2.as_str())
    );
    assert_ok(
        &sealed_git(&mx.clone_b, &["fetch", "-q", "origin"], &mx.id_b, &[]),
        "b fetches the push",
    );
    assert_eq!(rev(&mx.clone_b, "refs/remotes/origin/main"), c2);
    // B's pin records version 3 once a read applied something. (A fetch
    // with no new objects saves no pin: git sends no `fetch` command, and
    // the helper persists the pin only after applying, §6 step 5.)
    let info = stdout_of(&cli(&mx.clone_b, &mx.id_b, &["info", "origin"]));
    assert!(info.contains("format 3"), "{info}");
}

#[test]
fn a_new_vault_starts_post_quantum_when_the_device_has_both_kinds() {
    // The rekey ADR: with both kinds in the identity file, a new vault
    // starts with the post-quantum key; with only a classic one it is
    // classic, with a warning (the user's decision on 2026-12-03).
    let scratch = scratch("pq-init");
    let (classic, pq) = (Identity::generate_x25519(), Identity::generate_pq());
    for (name, ids, format) in [
        ("both", vec![&classic, &pq], 3),
        ("classic", vec![&classic], 2),
    ] {
        let remote = VaultRemote::init(scratch.join(format!("{name}.git")));
        let id = identities_file(&scratch, &format!("{name}.txt"), &ids);
        let src = SourceRepo::init_on(scratch.join(name), "sha1", "main");
        src.add_remote("origin", &remote.sealed_url());
        src.commit_file("note.md", "one\n", "first");
        let out = sealed_git(&src.dir, &["push", "-q", "origin", "main"], &id, &[]);
        assert_ok(&out, name);
        let m = remote.manifest("main", ids.last().expect("an identity"));
        assert_eq!(m.format, format, "{name}");
        assert_eq!(m.recipients.len(), 1, "{name}: one kind only");
        let warned = stderr_of(&out).contains("this new vault uses a classic X25519 key");
        assert_eq!(warned, format == 2, "{name}: {}", stderr_of(&out));
    }
}

#[test]
fn the_version_rules_bound_what_rekey_and_enroll_may_write() {
    let mx = Migrated::new("pq-rules");
    let tip = mx.remote.tip("main");
    let classic = Identity::generate_x25519().to_public().to_string();
    let other_pq = Identity::generate_pq().to_public().to_string();
    let run = |args: &[&str]| {
        let out = cli(&mx.src_a.dir, &mx.id_a, args);
        assert!(!out.status.success(), "{args:?}");
        stderr_of(&out)
    };
    // enroll keeps the version, so the key must be of the vault's kind.
    let err = run(&["enroll", &classic, "origin"]);
    assert!(err.contains("age does not mix the two"), "{err}");
    assert!(err.contains("git-remote-sealed rekey"), "{err}");
    // A vault never goes back to a lower version (§9.3).
    let err = run(&["rekey", "--apply", &classic, "--remote", "origin"]);
    assert!(err.contains("never goes back to a lower version"), "{err}");
    // One kind per set (§5).
    let err = run(&[
        "rekey", "--apply", &classic, &other_pq, "--remote", "origin",
    ]);
    assert!(err.contains("more than one kind"), "{err}");
    assert_eq!(mx.remote.tip("main"), tip, "nothing written");
    // An equal set and version writes nothing.
    let b = mx.b_pq.to_public().to_string();
    let out = cli(
        &mx.src_a.dir,
        &mx.id_a,
        &["rekey", "--apply", &b, "--remote", "origin"],
    );
    assert_ok(&out, "equal rekey");
    assert!(
        stdout_of(&out).contains("nothing to do"),
        "{}",
        stdout_of(&out)
    );
    assert_eq!(mx.remote.tip("main"), tip);
    // revoke takes the fingerprint `info` shows (a post-quantum key is too
    // long to type).
    let fp = mx.b_pq.to_public().fingerprint();
    let out = cli(&mx.src_a.dir, &mx.id_a, &["revoke", &fp, "origin"]);
    assert_ok(&out, "revoke by fingerprint");
    assert!(
        stdout_of(&out).contains(&format!("revoked {fp}")),
        "{}",
        stdout_of(&out)
    );
    assert_eq!(mx.manifest().recipients.len(), 1);

    // A device without a post-quantum identity cannot rekey to one: it
    // would lock itself out, and rekey never makes a key.
    let scratch = scratch("pq-rules-nokey");
    let lab_id = Identity::generate_x25519();
    let id = identities_file(&scratch, "c.txt", &[&lab_id]);
    let remote = VaultRemote::init(scratch.join("v.git"));
    let src = SourceRepo::init_on(scratch.join("c"), "sha1", "main");
    src.add_remote("origin", &remote.sealed_url());
    src.commit_file("note.md", "one\n", "first");
    assert_ok(
        &sealed_git(&src.dir, &["push", "-q", "origin", "main"], &id, &[]),
        "classic init",
    );
    let out = cli(&src.dir, &id, &["rekey", &other_pq, "--remote", "origin"]);
    assert!(!out.status.success());
    assert!(
        stderr_of(&out).contains("Run `git-remote-sealed keygen` first"),
        "{}",
        stderr_of(&out)
    );
}

// ===================== §5 / §7.4 / §10: forgeries =====================

#[test]
fn a_device_pinned_at_version_3_refuses_a_classic_forgery_before_decrypting() {
    // §10: A's classic key leaked and broke. The forger serves a version 2
    // vault encrypted to it, and a version 3 one that claims a post-quantum
    // set over the same classic stanza. A still holds the classic identity,
    // and refuses both — as a version-rule violation, not the format
    // regression a decrypted manifest would show: the stanza check ran
    // first, and the classic identity was never offered (§5).
    let mx = Migrated::new("pq-forge-pinned");
    assert_ok(&mx.fetch_a("origin"), "a reads the real vault");
    let pinned = mx.pinned_a();
    assert!(pinned.contains("format 3"), "{pinned}");
    let leaked = mx.a_classic.to_public();
    let attacker = Identity::generate_pq().to_public().to_string();
    let real = mx.manifest();
    for (format, declared) in [(2, vec![leaked.to_string()]), (3, vec![attacker])] {
        forge_on(
            &mx.remote,
            &mx.src_a,
            &real,
            format,
            std::slice::from_ref(&leaked),
            &declared,
            &mx.scratch,
        );
        let out = mx.fetch_a("origin");
        assert!(
            !out.status.success(),
            "forged version {format} must be refused"
        );
        let err = stderr_of(&out);
        assert!(err.contains("invalid vault"), "{err}");
        assert!(err.contains("encrypted to 1 X25519 key(s)"), "{err}");
        assert!(!err.contains("format regressed"), "{err}");
        assert_eq!(mx.pinned_a(), pinned, "the pin did not move");
    }
}

#[test]
fn a_device_still_pinned_at_version_2_is_the_documented_limit() {
    // §10: B has not fetched since the move, so its pin says version 2.
    // B's classic key leaked and broke. The forger serves a version 2
    // generation to it with a counter above the real one: B accepts it (the
    // limit), and then refuses the real version 3 vault as a rollback until
    // its pin is discarded.
    let mx = Migrated::new("pq-forge-pinned-2");
    let fetch_b = || sealed_git(&mx.clone_b, &["fetch", "-q", "origin"], &mx.id_b, &[]);
    // A pushes on; B has not seen it, so the forgery (which carries the
    // same refs) is what brings B the new objects, and B records it.
    mx.src_a.commit_file("note.md", "two\n", "second");
    let push = sealed_git(
        &mx.src_a.dir,
        &["push", "-q", "origin", "main"],
        &mx.id_a,
        &[],
    );
    assert_ok(&push, "a pushes at version 3");
    let real_tip = mx.remote.tip("main");
    let leaked = mx.b_classic.to_public();
    mx.forge(2, std::slice::from_ref(&leaked), &[leaked.to_string()]);
    let pinned = || {
        stdout_of(&cli(&mx.clone_b, &mx.id_b, &["info", "origin"]))
            .lines()
            .find(|l| l.starts_with("pinned:"))
            .expect("a pin")
            .to_owned()
    };
    assert!(pinned().contains("format 2"), "{}", pinned());
    assert_ok(&fetch_b(), "the limit: b accepts the forgery");
    let fooled = pinned();
    assert!(fooled.contains("format 2"), "{fooled}");

    mx.remote.set_branch("main", &real_tip);
    let out = fetch_b();
    assert!(
        !out.status.success(),
        "the real vault is now a rollback to b"
    );
    let err = stderr_of(&out);
    assert!(err.contains("rolled back"), "{err}");
    assert_eq!(pinned(), fooled, "the pin stays where the forgery put it");
}

#[test]
fn a_url_not_bound_yet_meets_the_format_check() {
    // Finding 6 in spec/README.md: through a URL spelling not bound yet the
    // reader cannot know the version before decrypting, so it offers its
    // classic identity and the version 2 forgery decrypts. The format check
    // refuses it: the pin, found by the vault id inside, records 3.
    let mx = Migrated::new("pq-forge-alias");
    assert_ok(&mx.fetch_a("origin"), "a reads the real vault");
    let leaked = mx.a_classic.to_public();
    mx.forge(2, std::slice::from_ref(&leaked), &[leaked.to_string()]);
    let alias = format!("sealed::file://{}", mx.remote.url());
    git(&mx.src_a.dir, &["remote", "add", "alias", &alias]);
    let out = mx.fetch_a("alias");
    assert!(
        !out.status.success(),
        "the alias must not accept the forgery"
    );
    let err = stderr_of(&out);
    assert!(err.contains("format regressed from 3 to 2"), "{err}");
}

#[test]
fn a_forged_version_3_label_never_raises_a_version_2_pin() {
    // §5: a manifest that breaks the version rules never advances the pin
    // ("a forged `format 3` label could raise a version 2 device's pin and
    // lock it out of its real vault"). The forgery declares a post-quantum
    // key over a classic stanza — the lines-only rule would have taken it
    // (note 5d). And no repair reads through it.
    let scratch = scratch("pq-forge-label");
    let (a, b) = (Identity::generate_x25519(), Identity::generate_x25519());
    let id_a = identities_file(&scratch, "a.txt", &[&a]);
    let remote = VaultRemote::init(scratch.join("vault.git"));
    let src = SourceRepo::init_on(scratch.join("a"), "sha1", "main");
    src.add_remote("origin", &remote.sealed_url());
    src.commit_file("note.md", "one\n", "first");
    assert_ok(
        &sealed_git(&src.dir, &["push", "-q", "origin", "main"], &id_a, &[]),
        "init",
    );
    assert_ok(
        &cli(
            &src.dir,
            &id_a,
            &["enroll", &b.to_public().to_string(), "origin"],
        ),
        "enroll b",
    );
    assert_ok(
        &sealed_git(&src.dir, &["fetch", "-q", "origin"], &id_a, &[]),
        "a reads",
    );
    let real_tip = remote.tip("main");
    let real = remote.manifest("main", &a);
    let attacker = Identity::generate_pq().to_public().to_string();
    forge_on(
        &remote,
        &src,
        &real,
        3,
        &[a.to_public()],
        &[attacker],
        &scratch,
    );
    let forged_tip = remote.tip("main");

    let out = sealed_git(&src.dir, &["fetch", "-q", "origin"], &id_a, &[]);
    assert!(!out.status.success());
    let err = stderr_of(&out);
    assert!(err.contains("invalid vault"), "{err}");
    assert!(err.contains("encrypted to 1 X25519 key(s)"), "{err}");
    let info = stdout_of(&cli(&src.dir, &id_a, &["info", "origin"]));
    assert!(info.contains("format 2"), "{info}");

    // §5: "A repair MUST NOT read through a violation of the version rules."
    let out = cli(&src.dir, &id_a, &["compact", "--repair", "origin"]);
    assert!(!out.status.success(), "repair must refuse");
    assert!(
        stderr_of(&out).contains("invalid vault"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(remote.tip("main"), forged_tip, "nothing written");

    // The real vault, served again, still reads: the pin was not raised.
    remote.set_branch("main", &real_tip);
    assert_ok(
        &sealed_git(&src.dir, &["fetch", "-q", "origin"], &id_a, &[]),
        "the real vault reads",
    );
}

#[test]
fn first_contact_holding_a_classic_identity_is_the_documented_limit() {
    // §10: "A device without a pin — a fresh clone, or after §7.5's discard
    // — that still holds a classic identity accepts it. Removing classic
    // identities from every device once its vaults are all version 3
    // closes that."
    let mx = Migrated::new("pq-forge-first");
    let leaked = mx.a_classic.to_public();
    mx.forge(2, std::slice::from_ref(&leaked), &[leaked.to_string()]);
    let clone = |name: &str, id: &Path| {
        sealed_git(
            &mx.scratch,
            &["clone", "-q", &mx.remote.sealed_url(), name],
            id,
            &[],
        )
    };
    assert_ok(&clone("fresh-classic", &mx.id_a), "the limit: accepted");
    let pq_only = identities_file(&mx.scratch, "a-pq.txt", &[&mx.a_pq]);
    let out = clone("fresh-pq", &pq_only);
    assert!(
        !out.status.success(),
        "without the classic identity the forgery cannot be opened"
    );
}

// ===================== keygen and the reminder =====================

#[test]
fn keygen_adds_one_post_quantum_key_and_prints_only_its_public_half() {
    // The rekey-and-keygen ADR: stdout gets only the public key (so
    // `keygen >> keys.txt` collects it), the identity file keeps its
    // classic key, and a second run prints the same key.
    let scratch = scratch("pq-keygen");
    let classic = Identity::generate_x25519();
    let id = identities_file(&scratch, "key.txt", &[&classic]);
    let src = SourceRepo::init_on(scratch.join("src"), "sha1", "main");
    let out = cli(&src.dir, &id, &["keygen"]);
    assert_ok(&out, "keygen");
    let public = stdout_of(&out);
    let key: Recipient = public.trim().parse().expect("stdout is one recipient");
    assert_eq!(public, format!("{key}\n"), "nothing else on stdout");
    assert!(public.starts_with("age1pq1"), "{public}");
    assert!(
        stderr_of(&out).contains("added a post-quantum key"),
        "{}",
        stderr_of(&out)
    );
    let ids = sealed::settings::parse_identity_file(&std::fs::read_to_string(&id).expect("read"))
        .expect("parses");
    assert_eq!(ids.len(), 2, "the classic key stays");

    let again = cli(&src.dir, &id, &["keygen"]);
    assert_ok(&again, "keygen again");
    assert_eq!(stdout_of(&again), public);
    assert!(
        stderr_of(&again).contains("nothing written"),
        "{}",
        stderr_of(&again)
    );

    // -o: another file, created; the hint says how to use it.
    let other = scratch.join("other.txt");
    let out = cli(
        &src.dir,
        &id,
        &["keygen", "-o", other.to_str().expect("utf8")],
    );
    assert_ok(&out, "keygen -o");
    assert_ne!(stdout_of(&out), public);
    assert!(other.exists());
    // info names the own post-quantum key by fingerprint, not in full.
    let out = cli(&src.dir, &id, &["info", "sealed::/nonexistent"]);
    let text = stdout_of(&out);
    assert!(
        text.contains(&format!(
            "recipient:  {}  post-quantum (this device",
            key.fingerprint()
        )),
        "{text}"
    );
    assert!(!text.contains(public.trim()), "{text}");
}

#[test]
fn info_shows_the_version_and_reminds_to_drop_the_classic_key() {
    let mx = Migrated::new("pq-info");
    assert_ok(&mx.fetch_a("origin"), "a reads");
    let out = cli(&mx.src_a.dir, &mx.id_a, &["info", "origin"]);
    assert_ok(&out, "info");
    let text = stdout_of(&out);
    assert!(
        text.contains("format:     version 3, post-quantum (ML-KEM-768 + X25519)"),
        "{text}"
    );
    let err = stderr_of(&out);
    assert!(
        err.contains("every sealed vault of this repository is version 3"),
        "{err}"
    );
    assert!(
        err.contains(&mx.a_classic.to_public().fingerprint()),
        "{err}"
    );
    // Without the classic identity there is nothing to remind about.
    let pq_only = identities_file(&mx.scratch, "a-pq.txt", &[&mx.a_pq]);
    let out = cli(&mx.src_a.dir, &pq_only, &["info", "origin"]);
    assert!(
        !stderr_of(&out).contains("version 3"),
        "{}",
        stderr_of(&out)
    );
}

// ===================== review findings =====================

#[test]
fn a_post_quantum_stanza_beside_a_broken_classic_one_is_refused() {
    // The forger adds its own post-quantum stanza next to the victim's
    // broken X25519 one and declares its own key at `format 3`. §5's stanza
    // rule refuses every non-post-quantum stanza in a version 3 header —
    // through a pinned URL, an alias not bound yet, and a fresh clone alike
    // (the classic identity decrypts it, then the version rules refuse).
    let mx = Migrated::new("pq-forge-mixed");
    assert_ok(&mx.fetch_a("origin"), "a reads the real vault");
    let leaked = mx.a_classic.to_public();
    let attacker = Identity::generate_pq().to_public();
    mx.forge(
        3,
        &[leaked.clone(), attacker.clone()],
        &[attacker.to_string()],
    );
    let h = crypt::header_stanzas(&mx.remote.file_bytes("main", "sealed-manifest.age"))
        .expect("header");
    assert_eq!(
        h.by_type.len(),
        2,
        "both kinds are in the forged header: {h}"
    );

    let alias = format!("sealed::file://{}", mx.remote.url());
    git(&mx.src_a.dir, &["remote", "add", "alias", &alias]);
    for remote in ["origin", "alias"] {
        let out = mx.fetch_a(remote);
        assert!(!out.status.success(), "{remote} must refuse");
        let err = stderr_of(&out);
        assert!(err.contains("invalid vault"), "{remote}: {err}");
        assert!(err.contains("1 X25519 key(s)"), "{remote}: {err}");
    }
    let out = sealed_git(
        &mx.scratch,
        &["clone", "-q", &mx.remote.sealed_url(), "fresh"],
        &mx.id_a,
        &[],
    );
    assert!(!out.status.success(), "a fresh clone refuses it too");
    assert!(
        stderr_of(&out).contains("invalid vault"),
        "{}",
        stderr_of(&out)
    );
}

#[test]
fn rekey_refuses_a_key_file_with_no_key() {
    // `keygen > dev.pub` that failed leaves an empty file. Read as "no
    // keys", it would drop that device from the list without a word.
    let mx = Migrated::new("pq-empty-key");
    let tip = mx.remote.tip("main");
    for (name, text) in [("empty.pub", ""), ("comments.pub", "# only a comment\n\n")] {
        let path = mx.scratch.join(name);
        std::fs::write(&path, text).expect("write");
        let out = cli(
            &mx.src_a.dir,
            &mx.id_a,
            &[
                "rekey",
                "--apply",
                path.to_str().expect("utf8"),
                "--remote",
                "origin",
            ],
        );
        assert!(!out.status.success(), "{name}");
        assert!(
            stderr_of(&out).contains("holds no key"),
            "{name}: {}",
            stderr_of(&out)
        );
    }
    assert_eq!(mx.remote.tip("main"), tip, "nothing written");
    assert_eq!(mx.manifest().recipients.len(), 2);
}

#[test]
fn rekey_names_a_mistyped_key_file_and_never_guesses_a_remote() {
    // Every argument but --remote's is a key source. A file name with a
    // typo is said to be missing; it is never tried as a remote, and a
    // remote named without --remote is not a key either.
    let mx = Migrated::new("pq-typo");
    let tip = mx.remote.tip("main");
    for (args, want) in [
        (
            vec!["rekey", "--apply", "devcie.pub"],
            "\"devcie.pub\": not a file, and not a key",
        ),
        (
            vec!["rekey", "--apply", "origin"],
            "\"origin\": not a file, and not a key",
        ),
        // revoke also takes a fingerprint, and a mistyped one says so.
        (vec!["revoke", "abcd-efgh-ijkl-mno1"], "or a fingerprint"),
    ] {
        let out = cli(&mx.src_a.dir, &mx.id_a, &args);
        assert!(!out.status.success(), "{args:?}");
        let err = stderr_of(&out);
        assert!(err.contains(want), "{args:?}: {err}");
        assert!(!err.contains("neither a remote"), "{args:?}: {err}");
    }
    assert_eq!(mx.remote.tip("main"), tip, "nothing written");
}

#[test]
fn a_device_pinned_at_version_2_without_a_post_quantum_key_is_told_what_to_do() {
    // The common case during a move: B still reads at version 2, another
    // device moved the vault to 3, and B has no post-quantum key yet. Not
    // age's "no matching keys", but what to run.
    let mx = Migrated::new("pq-old-device");
    let old = identities_file(&mx.scratch, "b-old.txt", &[&Identity::generate_x25519()]);
    let out = sealed_git(&mx.clone_b, &["fetch", "-q", "origin"], &old, &[]);
    assert!(!out.status.success());
    let err = stderr_of(&out);
    assert!(err.contains("this vault is version 3"), "{err}");
    assert!(err.contains("git-remote-sealed keygen"), "{err}");
}

#[test]
fn rekey_stops_when_the_vault_changed_since_its_plan() {
    // §9.3: a smaller set needs a confirmation that names both counts, so
    // the write must be the change the plan showed. Another device enrolls
    // C after A's plan was made: confirming that plan must not drop C.
    use sealed::compact::{self, Compaction, SetChange};
    use sealed::writer::{WriteError, WriterConfig};
    let mx = Migrated::new("pq-stale-plan");
    let git_dir = mx.src_a.dir.join(".git");
    let url = mx.remote.url();
    let identities = vec![mx.a_classic.clone(), mx.a_pq.clone()];
    let cfg = WriterConfig {
        own_recipients: identities.iter().map(Identity::to_public).collect(),
        chunk_bytes: 1 << 20,
    };
    // The plan: keep A and B, add D.
    let keys = vec![mx.b_pq.to_public(), Identity::generate_pq().to_public()];
    let plan_now = || {
        let vault = sealed::vaultrepo::VaultRepo::open(&git_dir, &url).expect("open");
        match compact::compact(
            &vault,
            &git_dir,
            &identities,
            &cfg,
            &SetChange::Replace {
                keys: keys.clone(),
                confirmed: None,
            },
        )
        .expect("plan")
        {
            Compaction::Planned(p) => p,
            other => panic!("expected a plan, got {other:?}"),
        }
    };
    let shown = plan_now();

    let c = Identity::generate_pq().to_public().to_string();
    assert_ok(
        &cli(&mx.clone_b, &mx.id_b, &["enroll", &c, "origin"]),
        "B enrolls C",
    );
    let tip = mx.remote.tip("main");
    let vault = sealed::vaultrepo::VaultRepo::open(&git_dir, &url).expect("open");
    let got = compact::compact(
        &vault,
        &git_dir,
        &identities,
        &cfg,
        &SetChange::Replace {
            keys: keys.clone(),
            confirmed: Some(shown),
        },
    );
    assert!(
        matches!(got, Err(WriteError::VaultChangedSincePlan)),
        "{got:?}"
    );
    assert_eq!(mx.remote.tip("main"), tip, "nothing written");
    assert!(mx.manifest().recipients.contains(&c), "C is still there");
    drop(vault);

    // A fresh plan names C as removed, and confirming it works.
    let fresh = plan_now();
    assert!(fresh.old.contains(&c) && !fresh.new.contains(&c));
    let vault = sealed::vaultrepo::VaultRepo::open(&git_dir, &url).expect("open");
    let got = compact::compact(
        &vault,
        &git_dir,
        &identities,
        &cfg,
        &SetChange::Replace {
            keys,
            confirmed: Some(fresh),
        },
    );
    assert!(matches!(got, Ok(Compaction::Done(_))), "{got:?}");
}

#[test]
fn a_secret_key_given_as_a_key_is_never_printed() {
    // Giving the identity file where a public key belongs is an easy
    // mix-up; no part of the secret may reach the terminal.
    let mx = Migrated::new("pq-secret-arg");
    let secret = sealed::keys::expose(&mx.a_pq.to_secret_string()).to_owned();
    let classic = sealed::keys::expose(&mx.a_classic.to_secret_string()).to_owned();
    let whole_file = format!("# created: 2026-12-04\n# public key: x\n{classic}");
    let spaced = format!(" {classic}");
    let shell_file = mx.scratch.join("env.txt");
    std::fs::write(&shell_file, format!("export K={classic}\n")).expect("write");
    for args in [
        vec!["enroll", mx.id_a.to_str().expect("utf8"), "origin"],
        vec![
            "rekey",
            mx.id_a.to_str().expect("utf8"),
            "--remote",
            "origin",
        ],
        // The secret itself, as a key or as the remote.
        vec!["rekey", secret.as_str()],
        vec!["rekey", "--remote", secret.as_str()],
        vec!["rekey", secret.as_str(), "--remote", "origin"],
        // The secret not at the start of the token: the whole identity
        // file as one argument (`"$(cat id.txt)"`), a leading space, a
        // line of shell in a key file.
        vec!["rekey", whole_file.as_str()],
        vec!["rekey", spaced.as_str()],
        vec!["rekey", "--remote", spaced.as_str()],
        vec!["revoke", spaced.as_str()],
        vec!["info", spaced.as_str()],
        vec!["rekey", shell_file.to_str().expect("utf8")],
        vec!["enroll", shell_file.to_str().expect("utf8")],
    ] {
        let out = cli(&mx.src_a.dir, &mx.id_a, &args);
        assert!(!out.status.success(), "{args:?}");
        let err = stderr_of(&out);
        assert!(err.contains("a secret key (not shown)"), "{args:?}: {err}");
        assert!(!err.contains("AGE-SECRET-KEY"), "{args:?}: {err}");
        assert!(!err.contains(&secret[20..40]), "{args:?}: {err}");
        assert!(!err.contains(&classic[20..40]), "{args:?}: {err}");
        assert!(
            !err.contains(&classic[classic.len() - 10..]),
            "{args:?}: {err}"
        );
    }
}

#[test]
fn a_device_with_only_a_post_quantum_key_meets_a_classic_vault() {
    // §5: a version 2 vault takes classic keys only, so `enroll` of a
    // post-quantum key is refused; the advice is the rekey.
    let scratch = scratch("pq-only-meets-v2");
    let classic = Identity::generate_x25519();
    let id = identities_file(&scratch, "a.txt", &[&classic]);
    let remote = VaultRemote::init(scratch.join("vault.git"));
    let src = SourceRepo::init_on(scratch.join("a"), "sha1", "main");
    src.add_remote("origin", &remote.sealed_url());
    src.commit_file("note.md", "one\n", "first");
    assert_ok(
        &sealed_git(&src.dir, &["push", "-q", "origin", "main"], &id, &[]),
        "classic init",
    );
    let pq_only = identities_file(&scratch, "b.txt", &[&Identity::generate_pq()]);
    let out = sealed_git(
        &scratch,
        &["clone", "-q", &remote.sealed_url(), "b"],
        &pq_only,
        &[],
    );
    assert!(!out.status.success());
    let err = stderr_of(&out);
    assert!(err.contains("this vault is version 2"), "{err}");
    assert!(err.contains("move the vault to post-quantum keys"), "{err}");
    assert!(!err.contains("enroll"), "{err}");
}

#[test]
fn a_version_2_vault_never_carries_a_post_quantum_stanza() {
    // §5, "in both directions": a version 2 header with a post-quantum
    // stanza is INVALID, even with no line naming the key. (Writing one
    // needs the victim's post-quantum recipient, a write capability per
    // §10, but `info` would show "version 2, classic" for it.)
    let scratch = scratch("pq-v2-pq-stanza");
    let classic = Identity::generate_x25519();
    let id = identities_file(&scratch, "a.txt", &[&classic]);
    let remote = VaultRemote::init(scratch.join("vault.git"));
    let src = SourceRepo::init_on(scratch.join("a"), "sha1", "main");
    src.add_remote("origin", &remote.sealed_url());
    src.commit_file("note.md", "one\n", "first");
    assert_ok(
        &sealed_git(&src.dir, &["push", "-q", "origin", "main"], &id, &[]),
        "classic init",
    );
    let real = remote.manifest("main", &classic);
    let victim = Identity::generate_pq();
    forge_on(
        &remote,
        &src,
        &real,
        2,
        &[victim.to_public()],
        &[],
        &scratch,
    );
    let pq_only = identities_file(&scratch, "b.txt", &[&victim]);
    let out = sealed_git(
        &scratch,
        &["clone", "-q", &remote.sealed_url(), "b"],
        &pq_only,
        &[],
    );
    assert!(!out.status.success(), "refused");
    let err = stderr_of(&out);
    assert!(err.contains("invalid vault"), "{err}");
    assert!(err.contains("needs another version"), "{err}");
}

#[test]
fn a_version_3_vault_opens_its_bundles_with_post_quantum_identities_only() {
    // §5: a version 3 vault is read with post-quantum identities only, "for
    // bundles alike". A bundle encrypted to a classic key the device holds
    // is never opened, even inside a valid version 3 manifest.
    let scratch = scratch("pq-bundle-kind");
    let (classic, pq) = (Identity::generate_x25519(), Identity::generate_pq());
    let id = identities_file(&scratch, "a.txt", &[&classic, &pq]);
    let src = SourceRepo::init(scratch.join("src"), "sha1");
    let c1 = src.commit_file("note.md", "one\n", "first");
    let bundle = src.bundle(&scratch.join("b1.bundle"), &["HEAD", "--all"]);
    let build = |name: &str, bundle_key: &Recipient| {
        let remote = VaultRemote::init(scratch.join(name));
        let mut files = Vec::new();
        add_hint_version(&mut files, 3);
        let rec = add_bundle(&mut files, bundle_key, 1, true, &bundle, None);
        let m = Manifest {
            format: 3,
            object_format: ObjectFormat::Sha1,
            vault_id: "3b".repeat(16),
            counter: 1,
            seqfloor: 1,
            recipients: [pq.to_public().to_string()].into_iter().collect(),
            bundles: [(1, rec)].into_iter().collect(),
            head: Some("refs/heads/main".into()),
            refs: [("refs/heads/main".to_owned(), c1.clone())]
                .into_iter()
                .collect(),
        };
        add_manifest(&mut files, &pq.to_public(), &m);
        remote.commit(&files, "main");
        remote
    };
    let clone = |remote: &VaultRemote, name: &str| {
        sealed_git(
            &scratch,
            &["clone", "-q", &remote.sealed_url(), name],
            &id,
            &[],
        )
    };
    let good = build("good.git", &pq.to_public());
    assert_ok(&clone(&good, "good"), "the post-quantum bundle reads");
    let bad = build("bad.git", &classic.to_public());
    let out = clone(&bad, "bad");
    assert!(!out.status.success(), "the classic bundle is never opened");
    assert!(
        stderr_of(&out).contains("decryption failed"),
        "{}",
        stderr_of(&out)
    );
}
