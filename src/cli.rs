//! User-facing subcommands of the `git-remote-sealed` binary, run inside a
//! repository:
//!
//! - `info [<remote-or-url>]` — read-only: the vault URL, the identity
//!   file, this device's recipient(s), what the pin remembers, and the
//!   vault's version and recipient set from its manifest (a listing-only
//!   read, §6 steps 1–4, which persists nothing);
//! - `keygen [-o <file>]` — add a post-quantum identity to the identity
//!   file (or `<file>`) and print its public key (the rekey-and-keygen
//!   ADR); a file that has one already gets no second;
//! - `enroll <key-or-file> [<remote-or-url>]` — §9.1: add a recipient and
//!   compact, so the whole history is readable by it;
//! - `revoke [--yes] <key-file-or-fingerprint> [<remote-or-url>]` — §9.1:
//!   remove a recipient (named by its key or its §5 fingerprint) and
//!   compact; `--yes` is required to remove this device's own key;
//! - `rekey [--apply] [--remote <remote-or-url>] <key-or-file>...` — §9.3: replace the
//!   whole set (this device's key of that type is added). The keys' type
//!   decides the version: this is how a vault becomes post-quantum.
//!   Without `--apply` it only prints the plan;
//! - `upgrade` — removed; says to use `rekey` (the rekey-and-keygen ADR);
//! - `forget --yes [<remote-or-url>]` — §7.5: discard this repository's
//!   mirror and vault binding for that remote, and the vault's pin and
//!   sequence memory unless another remote URL of this repository is still
//!   bound to the same vault (the pin is shared per vault, §7.4). Without
//!   `--yes` it prints the warning (forgetting under attack accepts the
//!   attack) and refuses;
//! - `compact [--repair] [<remote-or-url>]` — §9; `--repair` reads through
//!   a §5 declared-vs-actual mismatch so the rewrite fixes it.
//!
//! A remote is named by its git remote name (resolved with `git remote
//! get-url`) or given as a `sealed::<url>` URL. With no argument, the one
//! `sealed::` remote of the repository is used.

use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;

use crate::keys::{Kind, Recipient};

use crate::compact::{self, Compaction, Plan, SetChange};
use crate::helper::strip_scheme;
use crate::pinstore::{PinError, PinStore};
use crate::reader::{self, Inspection};
use crate::settings::{Settings, SettingsError};
use crate::srcrepo;
use crate::vaultrepo::{self, GitError, VaultRepo};
use crate::writer::WriteError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Info {
        remote: Option<String>,
    },
    Forget {
        yes: bool,
        remote: Option<String>,
    },
    Compact {
        /// §5 repair: read through a declared-vs-actual mismatch and
        /// rewrite the vault encrypted to the declared set.
        repair: bool,
        remote: Option<String>,
    },
    Enroll {
        key: String,
        remote: Option<String>,
    },
    Revoke {
        key: String,
        yes: bool,
        remote: Option<String>,
    },
    /// §9.3. `args` are keys, recipient files, or `-` (stdin). The remote
    /// is named by `--remote`, never guessed from the arguments: a guess
    /// once read a mistyped file name, or a secret key, as a remote.
    Rekey {
        args: Vec<String>,
        apply: bool,
        remote: Option<String>,
    },
    Keygen {
        output: Option<String>,
    },
    /// Removed in 0.4.0; kept for one release to point to `rekey`.
    Upgrade,
    /// `--version` / `-V`. Prints the tool version AND the format version,
    /// because "which helper is on this PATH" is a question about the
    /// FORMAT first: a helper speaking version 1 against a version 2 vault
    /// is a real failure mode, and the two version numbers move
    /// independently.
    Version,
    /// `--help` / `-h`. Without this the flag falls through to git's
    /// `<remote> <url>` form, is taken for a remote NAME, and the user gets
    /// an error about age identities — an answer to a question nobody asked.
    Help,
}

#[derive(Debug)]
pub enum CliError {
    Usage(String),
    Settings(SettingsError),
    Git(GitError),
    Write(WriteError),
    Pin(PinError),
    /// No (or more than one) `sealed::` remote to pick, or the argument
    /// names neither a remote nor a `sealed::` URL.
    NoSealedRemote(String),
    /// §7.5: `forget` without `--yes`.
    ForgetRefused {
        remote: String,
    },
    /// `enroll`/`revoke`/`rekey` with something that is not an age
    /// recipient. `token` is shortened: a post-quantum key is long.
    BadRecipient {
        token: String,
        detail: String,
    },
    /// A key argument that is neither a file nor shaped like a key: most
    /// likely a mistyped file name. `token` is already safe to show.
    NotAKey {
        token: String,
        /// `revoke` also takes a fingerprint.
        or_fingerprint: bool,
    },
    /// `upgrade` is gone.
    UpgradeRemoved,
    /// `keygen` with no file named and none configured.
    NoKeyFile,
    Keygen(crate::keygen::KeygenError),
    Io(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(u) => write!(f, "{u}"),
            CliError::Settings(e) => write!(f, "{e}"),
            CliError::Git(e) => write!(f, "{e}"),
            CliError::Write(e) => write!(f, "{e}"),
            CliError::Pin(e) => write!(f, "{e}"),
            CliError::NoSealedRemote(e) => write!(f, "{e}"),
            CliError::ForgetRefused { remote } => write!(
                f,
                "forget refused: this would discard the pin and sequence memory for {remote}.\n\
                 Those are what detect a rolled-back, forked, or substituted vault. The errors\n\
                 that make people reach for `forget` fire exactly when the host is misbehaving:\n\
                 forgetting while under attack ACCEPTS the attack, and every protection is gone\n\
                 until the next successful read re-establishes it.\n\
                 Only do this for a vault you deliberately deleted and re-created at the same\n\
                 URL (a new vault at a new URL needs no forget). To proceed:\n\
                 \x20   git-remote-sealed forget --yes {remote}"
            ),
            CliError::NotAKey {
                token,
                or_fingerprint,
            } => write!(
                f,
                "{token}: not a file, and not a key (a key starts with age1){}",
                if *or_fingerprint {
                    " or a fingerprint (`git-remote-sealed info` lists them)"
                } else {
                    ""
                }
            ),
            CliError::BadRecipient { token, detail } => write!(
                f,
                "{token} is not an age recipient ({detail}); expected the PUBLIC half of a key (`age1...` or `age1pq1...`), \
                 or a file of them, one per line"
            ),
            CliError::UpgradeRemoved => write!(
                f,
                "`upgrade` was removed in 0.4.0. To record the keys of a vault written before 0.3.0, name every key it should have:\n\
                 \x20   git-remote-sealed rekey [--remote <remote>] <key-or-file>...\n\
                 This device's own key is added for you. Run it without --apply first to see the plan"
            ),
            CliError::NoKeyFile => write!(
                f,
                "keygen needs a file to add the key to: give -o <file>, or set SEALED_IDENTITY, \
                 or `git config --global sealed.identity <file>`"
            ),
            CliError::Keygen(e) => write!(f, "{e}"),
            CliError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<SettingsError> for CliError {
    fn from(e: SettingsError) -> Self {
        CliError::Settings(e)
    }
}
impl From<GitError> for CliError {
    fn from(e: GitError) -> Self {
        CliError::Git(e)
    }
}
impl From<WriteError> for CliError {
    fn from(e: WriteError) -> Self {
        CliError::Write(e)
    }
}
impl From<PinError> for CliError {
    fn from(e: PinError) -> Self {
        CliError::Pin(e)
    }
}

pub const USAGE: &str = "usage: git-remote-sealed <remote> <url>            (invoked by git)\n\
       git-remote-sealed info [<remote-or-url>]\n\
       git-remote-sealed keygen [-o <file>]\n\
       git-remote-sealed enroll <key-or-file> [<remote-or-url>]\n\
       git-remote-sealed revoke [--yes] <key-file-or-fingerprint> [<remote-or-url>]\n\
       git-remote-sealed rekey [--apply] [--remote <remote-or-url>] <key-or-file>...\n\
       git-remote-sealed compact [--repair] [<remote-or-url>]\n\
       git-remote-sealed forget --yes [<remote-or-url>]\n\
       git-remote-sealed --version | --help\n\
\n\
  info      show the identity, the pin, and the recipients the vault records\n\
  keygen    add a post-quantum key to the identity file (or <file>) and\n\
            print its public half; again, it prints the same key\n\
  enroll    add a recipient (a device or a recovery key, the PUBLIC half of\n\
            its key) and compact, so the whole history becomes readable by it\n\
  revoke    remove a recipient and compact (--yes to remove this device's own)\n\
  rekey     replace the whole recipient list (this device's key is added);\n\
            post-quantum keys make the vault post-quantum. Prints the plan;\n\
            --apply writes it. Every device not listed loses access\n\
  compact   rewrite the vault as one snapshot; deleted history leaves the host\n\
            (--repair: also when the vault is encrypted to a different set\n\
            than its manifest declares, which every other command refuses)\n\
  forget    discard this repository's memory of the vault (read the warning)\n\
\n\
  The identity comes from SEALED_IDENTITY or `git config sealed.identity`.\n\
  Recipients live in the vault's manifest, not in config; the first push\n\
  declares this device's key, `enroll` adds the others. A key argument is\n\
  a key, a file of keys (one per line, # comments), or - for stdin.";

/// Recognize a subcommand invocation. `None` = not a subcommand (git's
/// `<remote> <url>` form). A remote literally named like a subcommand
/// cannot be driven by git through this binary (documented limitation).
pub fn parse_args(args: &[String]) -> Option<Result<Command, CliError>> {
    let (name, rest) = args.split_first()?;
    let cmd = match name.as_str() {
        "info" => positional(rest, 0, 1, &[]).map(|p| Command::Info {
            remote: p.remote(0),
        }),
        "forget" => not_taken(name, rest, APPLY, YES)
            .and_then(|()| positional(rest, 0, 1, &[YES]))
            .map(|p| Command::Forget {
                yes: p.has(YES),
                remote: p.remote(0),
            }),
        "compact" => positional(rest, 0, 1, &[REPAIR]).map(|p| Command::Compact {
            repair: p.has(REPAIR),
            remote: p.remote(0),
        }),
        "enroll" => positional(rest, 1, 2, &[]).map(|p| Command::Enroll {
            key: p.args[0].clone(),
            remote: p.remote(1),
        }),
        "revoke" => not_taken(name, rest, APPLY, YES)
            .and_then(|()| positional(rest, 1, 2, &[YES]))
            .map(|p| Command::Revoke {
                key: p.args[0].clone(),
                yes: p.has(YES),
                remote: p.remote(1),
            }),
        "rekey" => parse_rekey(rest),
        "keygen" => match rest {
            [] => Ok(Command::Keygen { output: None }),
            [o, file] if o == "-o" || o == "--output" => Ok(Command::Keygen {
                output: Some(file.clone()),
            }),
            _ => Err(CliError::Usage(USAGE.into())),
        },
        "upgrade" => Ok(Command::Upgrade),
        // Before the `<remote> <url>` fallthrough: git never invokes a
        // remote helper with these, and a vault URL cannot look like one.
        "--version" | "-V" if rest.is_empty() => Ok(Command::Version),
        "--help" | "-h" if rest.is_empty() => Ok(Command::Help),
        _ => return None,
    };
    Some(cmd)
}

/// `rekey [--apply] [--remote <remote-or-url>] <key-or-file>...`, flags
/// anywhere. Every other argument is a key source.
fn parse_rekey(rest: &[String]) -> Result<Command, CliError> {
    not_taken("rekey", rest, YES, APPLY)?;
    let usage = || CliError::Usage(USAGE.into());
    let (mut apply, mut remote, mut args) = (false, None, Vec::new());
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            APPLY => apply = true,
            "--remote" if remote.is_none() => remote = Some(it.next().ok_or_else(usage)?.clone()),
            "-" => args.push(a.clone()),
            _ if a.starts_with('-') => return Err(usage()),
            _ => args.push(a.clone()),
        }
    }
    Ok(Command::Rekey {
        args,
        apply,
        remote,
    })
}

/// The two flags are easy to swap, so the wrong one gets a one-line
/// pointer to the right one instead of the whole usage text; nothing runs.
fn not_taken(verb: &str, rest: &[String], given: &str, meant: &str) -> Result<(), CliError> {
    if !rest.iter().any(|a| a == given) {
        return Ok(());
    }
    let why = if meant == APPLY {
        "--apply runs the plan; without it, rekey only shows the plan."
    } else {
        "--yes accepts the risk the warning names."
    };
    Err(CliError::Usage(format!(
        "{verb} does not take {given}. Did you mean {meant}? {why}"
    )))
}

/// `rekey`: run the plan it showed (the user's decision on 2026-12-05).
const APPLY: &str = "--apply";
/// `revoke` of this device's own key, `forget`: accept the risk the
/// warning names. Not the same meaning as `--apply`, so not an alias.
const YES: &str = "--yes";
const REPAIR: &str = "--repair";

/// A verb's parsed arguments: the flags seen and the positional ones.
struct Parsed {
    flags: BTreeSet<String>,
    args: Vec<String>,
}

impl Parsed {
    fn has(&self, flag: &str) -> bool {
        self.flags.contains(flag)
    }

    /// The optional remote: the positional argument at `index`.
    fn remote(&self, index: usize) -> Option<String> {
        self.args.get(index).cloned()
    }
}

/// The verb's `flags` anywhere, plus `min..=max` positional arguments;
/// anything else — a flag the verb does not take included — is a usage
/// error, so that `info --yes` is refused rather than silently obeyed.
fn positional(rest: &[String], min: usize, max: usize, flags: &[&str]) -> Result<Parsed, CliError> {
    let mut parsed = Parsed {
        flags: BTreeSet::new(),
        args: Vec::new(),
    };
    for a in rest {
        if flags.contains(&a.as_str()) {
            parsed.flags.insert(a.clone());
        } else if a.starts_with('-') && a != "-" {
            return Err(CliError::Usage(USAGE.into()));
        } else {
            parsed.args.push(a.clone());
        }
    }
    if parsed.args.len() < min || parsed.args.len() > max {
        return Err(CliError::Usage(USAGE.into()));
    }
    Ok(parsed)
}

pub fn run(cmd: Command, out: &mut dyn Write) -> Result<(), CliError> {
    match cmd {
        Command::Info { remote } => info(remote.as_deref(), out),
        Command::Forget { yes, remote } => forget(yes, remote.as_deref(), out),
        Command::Compact { repair, remote } => {
            change_set(remote.as_deref(), SetChange::Keep { repair }, out)
        }
        Command::Enroll { key, remote } => {
            let key = one_key(&key)?;
            change_set(remote.as_deref(), SetChange::Enroll(key), out)
        }
        Command::Revoke { key, yes, remote } => {
            // A fingerprint names a member of the set; anything else is a key.
            let key = if is_fingerprint(&key) {
                key
            } else {
                match one_key(&key) {
                    Ok(k) => k.to_string(),
                    Err(CliError::NotAKey { token, .. }) => {
                        return Err(CliError::NotAKey {
                            token,
                            or_fingerprint: true,
                        })
                    }
                    Err(e) => return Err(e),
                }
            };
            change_set(remote.as_deref(), SetChange::Revoke { key, yes }, out)
        }
        Command::Rekey {
            args,
            apply,
            remote,
        } => rekey(&args, apply, remote.as_deref(), out),
        Command::Keygen { output } => keygen(output.as_deref(), out),
        Command::Upgrade => Err(CliError::UpgradeRemoved),
        Command::Version => writeln!(
            out,
            "git-remote-sealed {} (sealed vault formats {})",
            env!("CARGO_PKG_VERSION"),
            crate::format_versions_text()
        )
        .map_err(|e| CliError::Io(e.to_string())),
        // Asked for, so it is not an error: stdout and exit 0. A usage
        // MISTAKE still goes to stderr and exits non-zero, via CliError.
        Command::Help => writeln!(out, "{USAGE}").map_err(|e| CliError::Io(e.to_string())),
    }
}

/// `(label, url-without-scheme)` for the remote argument.
fn resolve_remote(git_dir: &Path, arg: Option<&str>) -> Result<(String, String), CliError> {
    match arg {
        Some(a) => {
            if let Some(url) = srcrepo::remote_url(git_dir, a)? {
                if !url.starts_with("sealed::") {
                    return Err(CliError::NoSealedRemote(format!(
                        "remote {a} is not a sealed:: remote (its URL is {url})"
                    )));
                }
                return Ok((format!("{a} ({url})"), strip_scheme(&url).to_owned()));
            }
            if a.starts_with("sealed::") {
                return Ok((a.to_owned(), strip_scheme(a).to_owned()));
            }
            Err(CliError::NoSealedRemote(format!(
                "{} is neither a remote of this repository nor a sealed:: URL",
                shown_token(a)
            )))
        }
        None => {
            let mut sealed = Vec::new();
            for name in srcrepo::remote_names(git_dir)? {
                if let Some(url) = srcrepo::remote_url(git_dir, &name)? {
                    if url.starts_with("sealed::") {
                        sealed.push((name, url));
                    }
                }
            }
            match sealed.as_slice() {
                [(name, url)] => Ok((format!("{name} ({url})"), strip_scheme(url).to_owned())),
                [] => Err(CliError::NoSealedRemote(
                    "this repository has no sealed:: remote; name one, or give a sealed:: URL"
                        .into(),
                )),
                many => Err(CliError::NoSealedRemote(format!(
                    "this repository has several sealed:: remotes ({}); name one",
                    many.iter()
                        .map(|(n, _)| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))),
            }
        }
    }
}

fn info(remote: Option<&str>, out: &mut dyn Write) -> Result<(), CliError> {
    let settings = Settings::load()?;
    let (label, url) = resolve_remote(&settings.git_dir, remote)?;
    let own: BTreeSet<String> = settings
        .own_recipients()
        .iter()
        .map(ToString::to_string)
        .collect();

    // Everything local first, and out before the vault is contacted: the
    // own recipient line is what the user is copying to another device's
    // `enroll`, and it must not wait on a network that may be down or an
    // ssh prompt — nor on the lock a push in another terminal holds.
    let mut text = String::new();
    text.push_str(&format!("vault:      {label}\n"));
    text.push_str(&format!(
        "identity:   {}\n",
        settings.identity_path.display()
    ));
    for r in &own {
        // A post-quantum key is about 1,960 characters: `keygen` prints
        // it again for copying, so `info` shows what people compare.
        if r.starts_with("age1pq1") {
            text.push_str(&format!(
                "recipient:  {}  post-quantum (this device; `git-remote-sealed keygen` prints the key)\n",
                crate::keys::fingerprint(r)
            ));
        } else {
            // Fingerprint first, to compare with the lists `info` and
            // `rekey` print; the key after it, to copy into `enroll`.
            text.push_str(&format!(
                "recipient:  {}  classic (this device): {r}\n",
                crate::keys::fingerprint(r)
            ));
        }
    }
    // §7.4 (M7): what this device remembers about the vault. Appendix A's
    // recovery checks ask a human to compare the vault id, and the rollback
    // story asks them to compare the counter — neither is actionable without
    // a reference value to compare AGAINST, which is what this prints. Read
    // straight from the pin file: no network, no lock.
    let pins = PinStore::new(&vaultrepo::sealed_root(&settings.git_dir));
    match pins.load_for_url(&url) {
        Ok(Some(pin)) => {
            text.push_str(&format!("vault id:   {}\n", pin.vault_id));
            // The pin is per vault: every other URL bound to it shares it.
            let others: Vec<String> = pins
                .urls_of_vault(&pin.vault_id)
                .unwrap_or_default()
                .into_iter()
                .filter(|u| *u != url)
                .collect();
            if !others.is_empty() {
                text.push_str(&format!(
                    "shared:     pin also used through {}\n",
                    others.join(", ")
                ));
            }
            text.push_str(&format!(
                "pinned:     counter {}, seqfloor {}, format {}, objectformat {}\n",
                pin.counter,
                pin.seqfloor,
                pin.format,
                pin.object_format.as_str()
            ));
            text.push_str(&format!(
                "memory:     {} confirmed sequence binding(s){}\n",
                pin.sequence_memory.len(),
                if pin.pending.is_empty() {
                    String::new()
                } else {
                    format!(
                        ", {} pending ({})",
                        pin.pending.len(),
                        pin.pending
                            .keys()
                            .map(u64::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            ));
        }
        Ok(None) => text.push_str("vault id:   (not yet seen from this repository)\n"),
        Err(e) => text.push_str(&format!("vault id:   (pin unreadable: {e})\n")),
    }
    emit(out, &text)?;

    // §5: the recipient set is whatever the vault's manifest declares —
    // read from the vault (steps 1–4 only: nothing is applied or pinned),
    // which takes the repository lock and contacts the remote. A vault this
    // device cannot reach right now still got everything above.
    let mut text = String::new();
    match declared_recipients(&settings, &url) {
        Ok(Some((format, set))) if set.is_empty() => {
            text.push_str(&format!("format:     {}\n", version_label(format)));
            text.push_str(
                "recipients: not recorded in this vault yet (record them with `git-remote-sealed rekey`)\n",
            )
        }
        Ok(Some((format, set))) => {
            text.push_str(&format!("format:     {}\n", version_label(format)));
            for r in &set {
                text.push_str(&format!("recipients: {}\n", marked(r, &own)));
            }
        }
        Ok(None) => text.push_str(
            "recipients: (vault not initialized yet: the first push declares this device's key)\n",
        ),
        Err(e) => text.push_str(&format!("recipients: (vault unreadable: {e})\n")),
    }
    text.push_str(
        "            To add a device: run `git-remote-sealed enroll <its key or key file>` here,\n\
         \x20           then clone there. Keys never move between devices; the new device's\n\
         \x20           own `git-remote-sealed info` (or `keygen`) shows the key to enroll.\n",
    );
    emit(out, &text)?;
    classic_reminder(&settings);
    Ok(())
}

/// The rekey-and-keygen ADR: once every sealed vault of this repository is
/// version 3, a classic identity here reads none of them — and FORMAT.md
/// §10's first-contact limit is exactly a device that still holds one.
/// Say so (stderr), from what the pins record: no network.
fn classic_reminder(settings: &Settings) {
    let classic: Vec<String> = settings
        .own_recipients()
        .iter()
        .filter(|r| r.kind() == Kind::X25519)
        .map(Recipient::fingerprint)
        .collect();
    if classic.is_empty() {
        return;
    }
    let pins = PinStore::new(&vaultrepo::sealed_root(&settings.git_dir));
    let mut formats = Vec::new();
    for name in srcrepo::remote_names(&settings.git_dir).unwrap_or_default() {
        if let Ok(Some(url)) = srcrepo::remote_url(&settings.git_dir, &name) {
            if url.starts_with("sealed::") {
                formats.push(
                    pins.load_for_url(strip_scheme(&url))
                        .ok()
                        .flatten()
                        .map(|p| p.format),
                );
            }
        }
    }
    if formats.is_empty() || formats.iter().any(|f| *f != Some(3)) {
        return;
    }
    eprintln!(
        "git-remote-sealed: note: every sealed vault of this repository is version 3 (post-quantum).\n\
         \x20 This device's classic key ({}) reads none of them. Once no other repository needs it,\n\
         \x20 delete it from {}: a fresh clone on a device that still holds it can be served a\n\
         \x20 forged classic vault by someone who breaks that key (FORMAT.md §10).",
        classic.join(", "),
        settings.identity_path.display()
    );
}

/// `keygen` (the rekey-and-keygen ADR): stdout gets only the public key,
/// so `keygen >> keys.txt` collects it; the rest goes to stderr.
fn keygen(output: Option<&str>, out: &mut dyn Write) -> Result<(), CliError> {
    let configured = configured_identity_path();
    let path = match (output, &configured) {
        (Some(o), _) => std::path::PathBuf::from(o),
        (None, Some(c)) => c.clone(),
        (None, None) => return Err(CliError::NoKeyFile),
    };
    let result = crate::keygen::add_pq_identity(&path).map_err(CliError::Keygen)?;
    let (public, added) = match result {
        crate::keygen::Keygen::Added(r) => (r, true),
        crate::keygen::Keygen::Existing(r) => (r, false),
    };
    emit(out, &format!("{public}\n"))?;
    if added {
        eprintln!(
            "git-remote-sealed: added a post-quantum key to {} (fingerprint {}).\n\
             \x20 Its public half is on stdout: give it to the device that runs `git-remote-sealed rekey`.",
            path.display(),
            public.fingerprint()
        );
    } else {
        eprintln!(
            "git-remote-sealed: {} already holds a post-quantum key (fingerprint {}); nothing written.\n\
             \x20 Its public half is on stdout.",
            path.display(),
            public.fingerprint()
        );
    }
    if configured.is_none() {
        eprintln!(
            "git-remote-sealed: to use it: git config --global sealed.identity {}",
            // Absolute: a global setting is read from every directory.
            std::fs::canonicalize(&path)
                .unwrap_or(path.clone())
                .display()
        );
    }
    Ok(())
}

/// The identity file `Settings` would read, without reading it (it may
/// not exist yet) and without needing a repository (`--global` config
/// works outside one).
fn configured_identity_path() -> Option<std::path::PathBuf> {
    if let Some(p) = std::env::var_os("SEALED_IDENTITY") {
        return Some(p.into());
    }
    let output = std::process::Command::new("git")
        .args(["config", "--get", "sealed.identity"])
        .output()
        .ok()?;
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (output.status.success() && !value.is_empty()).then(|| value.into())
}

/// Write and flush: `info` prints in two halves, and the first must reach
/// the terminal before the second blocks on the lock or the network.
fn emit(out: &mut dyn Write, text: &str) -> Result<(), CliError> {
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| CliError::Io(e.to_string()))
}

/// A recipient as people compare it (§5): its fingerprint and type, marked
/// when it is one of this device's own. Never the whole key: a
/// post-quantum one is about 1,960 characters.
fn marked(recipient: &str, own: &BTreeSet<String>) -> String {
    let kind = match Recipient::from_str(recipient) {
        Ok(r) => match r.kind() {
            Kind::X25519 => "classic",
            Kind::Pq => "post-quantum",
        },
        Err(_) => "other type",
    };
    let mine = if own.contains(recipient) {
        " (this device)"
    } else {
        ""
    };
    format!("{}  {kind}{mine}", crate::keys::fingerprint(recipient))
}

/// The version and recipient set the vault's manifest declares (`None` =
/// empty vault).
fn declared_recipients(
    settings: &Settings,
    url: &str,
) -> Result<Option<(u64, BTreeSet<String>)>, CliError> {
    let vault = VaultRepo::open(&settings.git_dir, url)?;
    match reader::inspect(&vault, &settings.identities).map_err(WriteError::Read)? {
        Inspection::Empty => Ok(None),
        Inspection::Vault(p) => Ok(Some((p.manifest().format, p.manifest().recipients.clone()))),
    }
}

/// A key argument (the rekey ADR): `-` reads stdin, a path names a file in
/// age's recipients-file shape (one key per line, `#` comments, blank
/// lines), anything else is a key.
fn keys_of(arg: &str) -> Result<Vec<Recipient>, CliError> {
    let text = if arg == "-" {
        let mut t = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut t)
            .map_err(|e| CliError::Io(format!("stdin: {e}")))?;
        t
    } else if Path::new(arg).is_file() {
        std::fs::read_to_string(arg).map_err(|e| CliError::Io(format!("{arg}: {e}")))?
    } else if arg.starts_with("age1") || is_secret_key(arg) {
        return parse_recipient(arg).map(|r| vec![r]);
    } else {
        return Err(CliError::NotAKey {
            token: shown_token(arg),
            or_fingerprint: false,
        });
    };
    let keys: Vec<Recipient> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(parse_recipient)
        .collect::<Result<_, _>>()?;
    // A file named on purpose holds a key. An empty one is most often
    // `keygen > dev.pub` that failed: reading it as "no keys" would drop
    // that device from a `rekey` without a word.
    if keys.is_empty() {
        let name = if arg == "-" { "stdin" } else { arg };
        return Err(CliError::Usage(format!(
            "{name} holds no key; nothing written (was it made by a `keygen` that failed?)"
        )));
    }
    Ok(keys)
}

/// `enroll` and `revoke` take one key, given any way `keys_of` reads.
fn one_key(arg: &str) -> Result<Recipient, CliError> {
    let mut keys = keys_of(arg)?;
    match keys.len() {
        1 => Ok(keys.remove(0)),
        n => Err(CliError::Usage(format!(
            "{arg} holds {n} keys; enroll and revoke take one (to replace the whole list, use rekey)"
        ))),
    }
}

/// §5's fingerprint shape: four groups of four base32 characters.
fn is_fingerprint(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 4
        && groups.iter().all(|g| {
            g.len() == 4
                && g.bytes()
                    .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        })
}

fn parse_recipient(token: &str) -> Result<Recipient, CliError> {
    if is_secret_key(token) {
        return Err(CliError::BadRecipient {
            token: shown_token(token),
            detail: "this is the SECRET half of a key, the line that stays on its device".into(),
        });
    }
    Recipient::from_str(token).map_err(|detail| CliError::BadRecipient {
        token: shown_token(token),
        detail,
    })
}

/// Anywhere in the token, not only at its start: `"$(cat id.txt)"`
/// starts with a comment, and a line like `export K=AGE-SECRET-KEY-...`
/// in a key file starts with something else.
fn is_secret_key(token: &str) -> bool {
    token.to_ascii_uppercase().contains("AGE-SECRET-KEY-")
}

/// A user's argument as an error message may show it. An identity given
/// where a key or remote belongs is an easy mix-up: no part of a token
/// that holds a secret key goes to the terminal (or a log). Anything
/// long is shortened.
fn shown_token(token: &str) -> String {
    if is_secret_key(token) {
        "a secret key (not shown)".into()
    } else if token.chars().count() <= 200 {
        // A remote name or URL whole; a post-quantum key (about 1,960
        // characters) is shortened.
        format!("{token:?}")
    } else {
        shorten(token)
    }
}

/// A token for an error message: whole when short, else its ends.
fn shorten(token: &str) -> String {
    if token.chars().count() <= 70 {
        return format!("{token:?}");
    }
    let head: String = token.chars().take(20).collect();
    let tail: String = token
        .chars()
        .rev()
        .take(10)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{head}...{tail} ({} characters)", token.chars().count())
}

/// A key or fingerprint argument as messages show it: a fingerprint.
fn shown(key_or_fingerprint: &str) -> String {
    if is_fingerprint(key_or_fingerprint) {
        key_or_fingerprint.to_owned()
    } else {
        crate::keys::fingerprint(key_or_fingerprint)
    }
}

fn version_label(v: u64) -> String {
    match Kind::for_version(v) {
        Some(k) => format!("version {v}, {}", k.describe()),
        None => format!("version {v}"),
    }
}

/// §9.3: what a replacement would do, by fingerprint.
fn plan_text(label: &str, plan: &Plan, own: &BTreeSet<String>) -> String {
    let mut t = String::new();
    if plan.from_version == plan.to_version {
        t.push_str(&format!("{label}: {}\n", version_label(plan.to_version)));
    } else {
        t.push_str(&format!(
            "{label}: {} -> {}\n",
            version_label(plan.from_version),
            version_label(plan.to_version)
        ));
    }
    let section = |t: &mut String, title: &str, keys: Vec<&String>| {
        if !keys.is_empty() {
            t.push_str(&format!("{title} {} key(s):\n", keys.len()));
            for k in keys {
                t.push_str(&format!("    {}\n", marked(k, own)));
            }
        }
    };
    section(&mut t, "remove", plan.old.difference(&plan.new).collect());
    section(&mut t, "keep", plan.old.intersection(&plan.new).collect());
    section(&mut t, "add", plan.new.difference(&plan.old).collect());
    if plan.old.is_empty() {
        t.push_str(&format!(
            "(this vault has not recorded its keys; it is encrypted to {} key(s) now)\n",
            plan.old_count
                .map_or_else(|| "an unknown number of".to_owned(), |n| n.to_string())
        ));
    }
    if plan.is_smaller() {
        let n = plan.old_count.unwrap_or_default();
        t.push_str(&format!(
            "The vault is encrypted to {n} key(s) now and the new list has {}: the {} left out can no longer read what this writes.\n",
            plan.new.len(),
            n - plan.new.len()
        ));
    }
    t.push_str(
        "Every key not in the new list loses access to the result; a recovery key is the one people forget.\n\
         Compare the fingerprints with what each device shows under `git-remote-sealed info`.\n",
    );
    t
}

/// `rekey` (§9.3): the plan without `--apply`; with it, the plan and then
/// the write.
fn rekey(
    args: &[String],
    apply: bool,
    remote: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let settings = Settings::load()?;
    let mut keys = Vec::new();
    for a in args {
        keys.extend(keys_of(a)?);
    }
    let (label, url) = resolve_remote(&settings.git_dir, remote)?;
    let vault = VaultRepo::open(&settings.git_dir, &url)?;
    let cfg = settings.writer_config();
    let own: BTreeSet<String> = cfg.own_recipients.iter().map(ToString::to_string).collect();
    let plan = match compact::compact(
        &vault,
        &settings.git_dir,
        &settings.identities,
        &cfg,
        &SetChange::Replace {
            keys: keys.clone(),
            confirmed: None,
        },
    )? {
        Compaction::Planned(plan) => plan,
        Compaction::NothingToDo { recipients } => {
            return emit(
                out,
                &format!(
                    "{label} already has exactly these {} key(s) at this version; nothing to do.\n",
                    recipients.len()
                ),
            )
        }
        Compaction::Done(_) => unreachable!("a plan writes nothing"),
    };
    emit(out, &plan_text(&label, &plan, &own))?;
    if !apply {
        return emit(out, "Nothing written. Run again with --apply to do it.\n");
    }
    drop(vault);
    let confirmed = Some(plan);
    change_set(remote, SetChange::Replace { keys, confirmed }, out)?;
    classic_reminder(&settings);
    Ok(())
}

/// `compact`, `enroll`, `revoke`, `rekey --apply`: a compaction (§9), with
/// the set changed per `change` (§9.1, §9.3), reported with the recorded
/// keys by fingerprint — what the other devices compare in `info`.
fn change_set(
    remote: Option<&str>,
    change: SetChange,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let settings = Settings::load()?;
    let (label, url) = resolve_remote(&settings.git_dir, remote)?;
    let vault = VaultRepo::open(&settings.git_dir, &url)?;
    let cfg = settings.writer_config();
    let outcome = compact::compact(
        &vault,
        &settings.git_dir,
        &settings.identities,
        &cfg,
        &change,
    )?;
    if let Compaction::Done(report) = &outcome {
        for w in &report.warnings {
            eprintln!("git-remote-sealed: warning: {w}");
        }
    }
    let own: BTreeSet<String> = cfg.own_recipients.iter().map(ToString::to_string).collect();
    let listing = |set: &BTreeSet<String>| -> String {
        set.iter()
            .map(|r| format!("    {}\n", marked(r, &own)))
            .collect()
    };
    let text = match (&change, outcome) {
        (_, Compaction::Planned(plan)) => plan_text(&label, &plan, &own),
        (change, Compaction::NothingToDo { recipients }) => {
            let why = match change {
                SetChange::Enroll(key) => {
                    format!("{} is already a recipient of {label}", key.fingerprint())
                }
                SetChange::Revoke { key, .. } => {
                    format!("{} is not a recipient of {label}", shown(key))
                }
                SetChange::Replace { .. } => {
                    format!("{label} already has exactly these keys at this version")
                }
                SetChange::Keep { .. } => unreachable!("Keep always compacts"),
            };
            format!(
                "{why}; nothing to do.\nrecipients ({}):\n{}",
                recipients.len(),
                listing(&recipients)
            )
        }
        (change, Compaction::Done(report)) => {
            let what = match change {
                SetChange::Enroll(key) => format!("enrolled {} in {label}", key.fingerprint()),
                SetChange::Revoke { key, .. } => format!(
                    "revoked {} from {label}\n\
                     (not erasure: earlier generations the host may retain stay readable by it, \
                     and it keeps whatever it already fetched)",
                    shown(key)
                ),
                SetChange::Replace { .. } if report.format != report.previous_format => format!(
                    "rekeyed {label}: now {}\n\
                     (generations written before this stay {}, and the host may keep them)",
                    version_label(report.format),
                    version_label(report.previous_format)
                ),
                SetChange::Replace { .. } => format!("rekeyed {label}"),
                SetChange::Keep { .. } => match &report.repaired {
                    Some(m) => format!(
                        "compacted and repaired {label}: {m}, so every file is now re-encrypted to the declared set"
                    ),
                    None => format!("compacted {label}"),
                },
            };
            let how = match report.allocated {
                Some(seq) => format!("one -full bundle at sequence {seq}"),
                None => "zero refs, manifest-only generation".to_owned(),
            };
            format!(
                "{what}.\nThe vault is now encrypted to {} recipient(s):\n{}\
                 (compacted: {how}, counter {}, attempt {})\n",
                report.recipients.len(),
                listing(&report.recipients),
                report.counter,
                report.attempts
            )
        }
    };
    out.write_all(text.as_bytes())
        .map_err(|e| CliError::Io(e.to_string()))
}

fn forget(yes: bool, remote: Option<&str>, out: &mut dyn Write) -> Result<(), CliError> {
    let git_dir = crate::settings::resolve_git_dir()?;
    let (label, url) = resolve_remote(&git_dir, remote)?;
    if !yes {
        return Err(CliError::ForgetRefused { remote: label });
    }
    // Take the §6.1 lock first so no concurrent operation is mid-write.
    let vault = VaultRepo::open(&git_dir, &url)?;
    let state = vault.state_dir().to_path_buf();
    // Forget BEFORE migrating 0.1.0 records, never through the migration:
    // the record the user distrusts may be the one that already merged,
    // or the one that could not — either way it goes now, unmerged, and
    // a migration that failed on it can succeed afterwards.
    let pins = PinStore::new(&vaultrepo::sealed_root(&git_dir));
    pins.discard_legacy(&url)?;
    let forgotten = pins.forget_url(&url)?;
    let migration = pins.migrate_legacy();
    drop(vault);
    if let Err(e) = migration {
        writeln!(out, "note: {e}").map_err(|e| CliError::Io(e.to_string()))?;
    }
    match (&forgotten.vault_id, forgotten.pin_removed) {
        (Some(vault_id), true) => writeln!(
            out,
            "forgot the pin, sequence memory, and mirror for {label}\n\
             (vault {vault_id}, {}).\n\
             Rollback, fork, and substitution protection for this vault is gone until the\n\
             next successful read re-establishes it.",
            state.display()
        ),
        (Some(vault_id), false) => writeln!(
            out,
            "forgot the mirror and the vault binding for {label}\n\
             ({}).\n\
             The pin and sequence memory for vault {vault_id} are KEPT: this repository\n\
             still reaches that vault through {}.\n\
             They protect every URL of the vault; forget those URLs too only if the vault\n\
             was deliberately re-created.",
            state.display(),
            forgotten.kept_for.join(", ")
        ),
        (None, _) => writeln!(
            out,
            "forgot the mirror for {label} ({}); this repository held no pin for it.",
            state.display()
        ),
    }
    .map_err(|e| CliError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_and_help_are_commands_not_remote_names() {
        // Without this, both fall through to git's `<remote> <url>` form,
        // are read as a remote NAME, and answer with an error about age
        // identities — the first thing a new user types, answered wrongly.
        let mut out = Vec::new();
        run(Command::Version, &mut out).expect("version");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains(env!("CARGO_PKG_VERSION")), "{text}");
        // The FORMAT version is the load-bearing half: a helper speaking
        // version 1 at a version 2 vault is a real failure mode.
        assert!(text.contains("formats 2 and 3"), "{text}");

        for a in [["--version"], ["-V"]] {
            assert!(
                matches!(parse_args(&args(&a)), Some(Ok(Command::Version))),
                "{a:?}"
            );
        }
        for a in [["--help"], ["-h"]] {
            assert!(
                matches!(parse_args(&args(&a)), Some(Ok(Command::Help))),
                "{a:?}"
            );
        }

        // Only bare. `--version` with an argument is not a version request,
        // and must not shadow a URL that happens to start with a dash.
        assert!(parse_args(&args(&["--version", "x"])).is_none());
        assert!(parse_args(&args(&["--help", "x"])).is_none());
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn subcommands_parse_and_helper_form_does_not() {
        assert!(parse_args(&args(&["origin", "sealed::/x"])).is_none());
        assert!(parse_args(&args(&[])).is_none());
        assert_eq!(
            parse_args(&args(&["info"])).map(Result::ok),
            Some(Some(Command::Info { remote: None }))
        );
        assert_eq!(
            parse_args(&args(&["forget", "--yes", "origin"])).map(Result::ok),
            Some(Some(Command::Forget {
                yes: true,
                remote: Some("origin".into())
            }))
        );
        assert_eq!(
            parse_args(&args(&["forget"])).map(Result::ok),
            Some(Some(Command::Forget {
                yes: false,
                remote: None
            }))
        );
        assert_eq!(
            parse_args(&args(&["compact", "sealed::/v"])).map(Result::ok),
            Some(Some(Command::Compact {
                repair: false,
                remote: Some("sealed::/v".into())
            }))
        );
        assert_eq!(
            parse_args(&args(&["compact", "--repair"])).map(Result::ok),
            Some(Some(Command::Compact {
                repair: true,
                remote: None
            }))
        );
        assert!(matches!(
            parse_args(&args(&["info", "a", "b"])),
            Some(Err(CliError::Usage(_)))
        ));
        assert!(matches!(
            parse_args(&args(&["forget", "--no"])),
            Some(Err(CliError::Usage(_)))
        ));
        // A flag a verb does not take is a usage error, not silently
        // accepted: USAGE lists these verbs without it.
        for a in [
            &["info", "--yes"][..],
            &["compact", "--yes"],
            &["enroll", "age1x", "--yes"],
            &["rekey", "--repair"],
            &["revoke", "age1x", "--repair"],
            &["forget", "--repair"],
        ] {
            assert!(
                matches!(parse_args(&args(a)), Some(Err(CliError::Usage(_)))),
                "{a:?}"
            );
        }
    }

    #[test]
    fn recipient_verbs_parse() {
        let key = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
        assert_eq!(
            parse_args(&args(&["enroll", key])).map(Result::ok),
            Some(Some(Command::Enroll {
                key: key.into(),
                remote: None
            }))
        );
        assert_eq!(
            parse_args(&args(&["enroll", key, "origin"])).map(Result::ok),
            Some(Some(Command::Enroll {
                key: key.into(),
                remote: Some("origin".into())
            }))
        );
        assert_eq!(
            parse_args(&args(&["revoke", "--yes", key])).map(Result::ok),
            Some(Some(Command::Revoke {
                key: key.into(),
                yes: true,
                remote: None
            }))
        );
        assert_eq!(
            parse_args(&args(&["revoke", key, "origin", "--yes"])).map(Result::ok),
            Some(Some(Command::Revoke {
                key: key.into(),
                yes: true,
                remote: Some("origin".into())
            }))
        );
        // `upgrade` is a stub whatever it is given: it says to use rekey.
        for a in [&["upgrade"][..], &["upgrade", "--yes", "sealed::/v"]] {
            assert_eq!(
                parse_args(&args(a)).map(Result::ok),
                Some(Some(Command::Upgrade))
            );
        }
        assert!(CliError::UpgradeRemoved.to_string().contains("rekey"));
        for (a, output) in [
            (vec!["keygen"], None),
            (vec!["keygen", "-o", "k.txt"], Some("k.txt".to_owned())),
            (
                vec!["keygen", "--output", "k.txt"],
                Some("k.txt".to_owned()),
            ),
        ] {
            assert_eq!(
                parse_args(&args(&a)).map(Result::ok),
                Some(Some(Command::Keygen { output })),
                "{a:?}"
            );
        }
        for a in [
            vec!["keygen", "-o"],
            vec!["keygen", "k.txt"],
            vec!["keygen", "--yes"],
        ] {
            assert!(
                matches!(parse_args(&args(&a)), Some(Err(CliError::Usage(_)))),
                "{a:?}"
            );
        }
        // rekey: any number of key sources, `-` included, and the flags
        // anywhere. Without --remote, every argument is a key source.
        assert_eq!(
            parse_args(&args(&[
                "rekey", "keys.txt", "--remote", "origin", "-", "--apply"
            ]))
            .map(Result::ok),
            Some(Some(Command::Rekey {
                args: vec!["keys.txt".into(), "-".into()],
                apply: true,
                remote: Some("origin".into()),
            }))
        );
        assert_eq!(
            parse_args(&args(&["rekey", "keys.txt", "origin"])).map(Result::ok),
            Some(Some(Command::Rekey {
                args: vec!["keys.txt".into(), "origin".into()],
                apply: false,
                remote: None,
            }))
        );
        // --apply runs a plan, --yes accepts a risk: the swapped flag gets
        // a pointer to the right one, not the whole usage, and nothing runs.
        for (a, meant) in [
            (vec!["rekey", "--yes", "keys.txt"], "--apply"),
            (vec!["forget", "--apply", "origin"], "--yes"),
            (vec!["revoke", "age1x", "--apply"], "--yes"),
        ] {
            match parse_args(&args(&a)) {
                Some(Err(CliError::Usage(u))) => {
                    assert!(u.contains(&format!("Did you mean {meant}?")), "{u}");
                    assert!(!u.contains("usage:"), "{u}");
                }
                other => panic!("{a:?}: {other:?}"),
            }
        }
        for a in [
            vec!["rekey", "--remote"],
            vec!["rekey", "--remote", "a", "--remote", "b"],
            vec!["rekey", "--repair"],
            vec!["info", "--apply"],
            vec!["compact", "--apply"],
        ] {
            assert!(
                matches!(parse_args(&args(&a)), Some(Err(CliError::Usage(_)))),
                "{a:?}"
            );
        }
        // The key is required, and only one remote fits.
        assert!(matches!(
            parse_args(&args(&["enroll"])),
            Some(Err(CliError::Usage(_)))
        ));
        assert!(matches!(
            parse_args(&args(&["revoke", key, "a", "b"])),
            Some(Err(CliError::Usage(_)))
        ));
        // Not a recipient: refused at run time, before any vault work.
        let mut out = Vec::new();
        assert!(matches!(
            run(
                Command::Enroll {
                    key: "AGE-SECRET-KEY-1NOTPUBLIC".into(),
                    remote: None
                },
                &mut out
            ),
            Err(CliError::BadRecipient { .. })
        ));
        // Help names every verb.
        for verb in ["enroll", "revoke", "rekey", "compact", "forget", "info"] {
            assert!(
                USAGE.contains(&format!("git-remote-sealed {verb}")),
                "{verb}"
            );
        }
    }
}
