//! Per-repository settings the helper and the subcommands share: which
//! repository we are driven for, the age identity (§5: decryption needs
//! one), and the writer-local chunk threshold (§4.2). The recipient set is
//! NOT a setting: §5 has the manifest declare it, and a writer learns whom
//! to encrypt to from the manifest it validated.
//!
//! Sources, in order:
//! - identity: `SEALED_IDENTITY` (path to an age identity file), else
//!   `git config sealed.identity`;
//! - chunk threshold: `git config sealed.chunk-mb`, default 4 (§4.2's
//!   SHOULD for JGit-on-Android recipients; with unbounded chunk counts
//!   small chunks cost nothing, so the safe value is the default);
//! - the LEGACY recipient list: every value of `git config --get-all
//!   sealed.recipients`, each split on whitespace, each an `age1…` X25519
//!   recipient. Before 0.3.0 this was the per-device half of the recipient
//!   set. It is read in exactly two places now: `upgrade` (§9.2) records
//!   it, and writes to a current vault check it against the manifest — a
//!   key it names that the vault does not have is refused, never silently
//!   ignored (`writer::writable_set`).

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::keys::{Identity, Recipient};

use crate::srcrepo;
use crate::vaultrepo::GitError;
use crate::writer::WriterConfig;

/// Default chunk threshold in MiB (§4.2).
pub const DEFAULT_CHUNK_MB: u64 = 4;

#[derive(Debug)]
pub enum SettingsError {
    /// Could not resolve the repository we are driven for.
    NoGitDir(String),
    /// No identity source: neither `SEALED_IDENTITY` nor `sealed.identity`.
    NoIdentity,
    /// The identity file exists but yields no usable age identity.
    BadIdentityFile {
        path: String,
        detail: String,
    },
    /// `sealed.recipients` holds a token that is not an age X25519 recipient.
    BadRecipient {
        token: String,
        detail: String,
    },
    /// `sealed.chunk-mb` is not a positive integer.
    BadChunkMb(String),
    Git(GitError),
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettingsError::NoGitDir(e) => {
                write!(f, "cannot determine the local repository: {e}")
            }
            SettingsError::NoIdentity => write!(
                f,
                "no age identity: set SEALED_IDENTITY to an identity file path, \
                 or `git config sealed.identity <path>`"
            ),
            SettingsError::BadIdentityFile { path, detail } => {
                write!(f, "identity file {path}: {detail}")
            }
            SettingsError::BadRecipient { token, detail } => write!(
                f,
                "sealed.recipients entry {token:?} is not an age recipient: {detail}"
            ),
            SettingsError::BadChunkMb(v) => write!(
                f,
                "sealed.chunk-mb must be a positive integer (MiB), got {v:?}"
            ),
            SettingsError::Git(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SettingsError {}

impl From<GitError> for SettingsError {
    fn from(e: GitError) -> Self {
        SettingsError::Git(e)
    }
}

/// Everything resolved from the environment and the repository's config.
pub struct Settings {
    pub git_dir: PathBuf,
    pub identity_path: PathBuf,
    pub identities: Vec<Identity>,
    /// The legacy `sealed.recipients` list, validated, in config order
    /// (see the module comment for its two remaining uses).
    pub legacy_recipients: Vec<Recipient>,
    /// Writer-local chunk threshold in bytes (§4.2).
    pub chunk_bytes: u64,
}

impl Settings {
    /// Resolve for the repository git is driving us for (or the one the
    /// current directory is in).
    pub fn load() -> Result<Settings, SettingsError> {
        let git_dir = resolve_git_dir()?;
        Settings::load_for(git_dir)
    }

    pub fn load_for(git_dir: PathBuf) -> Result<Settings, SettingsError> {
        let identity_path = identity_path(&git_dir)?;
        let text = std::fs::read_to_string(&identity_path).map_err(|e| {
            SettingsError::BadIdentityFile {
                path: identity_path.display().to_string(),
                detail: e.to_string(),
            }
        })?;
        let identities =
            parse_identity_file(&text).map_err(|detail| SettingsError::BadIdentityFile {
                path: identity_path.display().to_string(),
                detail,
            })?;

        let mut legacy_recipients = Vec::new();
        for value in srcrepo::config_get_all(&git_dir, "sealed.recipients")? {
            for token in value.split_whitespace() {
                let r =
                    Recipient::from_str(token).map_err(|detail| SettingsError::BadRecipient {
                        token: token.to_owned(),
                        detail: detail.to_string(),
                    })?;
                legacy_recipients.push(r);
            }
        }

        // 0.2.x's opt-in for writing with fewer recipients than the vault
        // has. `revoke` replaced it (0.3.0); a value left behind would
        // otherwise be ignored without a word, and its owner is exactly
        // the user the upgrade's count check is about to confuse.
        if srcrepo::config_get(&git_dir, "sealed.allow-recipient-shrink")?.is_some() {
            eprintln!(
                "git-remote-sealed: warning: sealed.allow-recipient-shrink has no effect since 0.3.0 (`git-remote-sealed revoke <age1...>` removes a key; `upgrade --yes` records a smaller set); remove it from config: git config --show-origin --get-all sealed.allow-recipient-shrink"
            );
        }

        let chunk_mb = match srcrepo::config_get(&git_dir, "sealed.chunk-mb")? {
            None => DEFAULT_CHUNK_MB,
            Some(v) => v
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| *n >= 1)
                .ok_or(SettingsError::BadChunkMb(v))?,
        };

        Ok(Settings {
            git_dir,
            identity_path,
            identities,
            legacy_recipients,
            chunk_bytes: chunk_mb.saturating_mul(1024 * 1024),
        })
    }

    /// The recipients this device's own identities correspond to.
    pub fn own_recipients(&self) -> Vec<Recipient> {
        self.identities.iter().map(Identity::to_public).collect()
    }

    /// The writer's configuration: this device's own recipients (what a
    /// vault-initializing write declares, §8) and the legacy list.
    pub fn writer_config(&self) -> WriterConfig {
        WriterConfig {
            own_recipients: self.own_recipients(),
            legacy_recipients: self.legacy_recipients.clone(),
            chunk_bytes: self.chunk_bytes,
        }
    }
}

/// The repository git is driving this helper for: GIT_DIR (git sets it when
/// invoking remote helpers), else `git rev-parse` from the working directory.
pub fn resolve_git_dir() -> Result<PathBuf, SettingsError> {
    let raw = match std::env::var_os("GIT_DIR") {
        Some(d) => PathBuf::from(d),
        None => {
            let output = std::process::Command::new("git")
                .args(["rev-parse", "--absolute-git-dir"])
                .output()
                .map_err(|e| SettingsError::NoGitDir(e.to_string()))?;
            if !output.status.success() {
                return Err(SettingsError::NoGitDir(
                    String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                ));
            }
            PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
        }
    };
    // GIT_DIR may be relative (e.g. `.git`); state paths must survive our
    // subprocesses running elsewhere.
    std::fs::canonicalize(&raw).map_err(|e| SettingsError::NoGitDir(format!("{raw:?}: {e}")))
}

fn identity_path(git_dir: &Path) -> Result<PathBuf, SettingsError> {
    if let Some(p) = std::env::var_os("SEALED_IDENTITY") {
        return Ok(PathBuf::from(p));
    }
    match srcrepo::config_get(git_dir, "sealed.identity")? {
        Some(p) => Ok(PathBuf::from(p.trim())),
        None => Err(SettingsError::NoIdentity),
    }
}

/// Parse an age identity file: `#` comment lines and blank lines are
/// ignored; every remaining line must be an age X25519 secret key.
pub fn parse_identity_file(text: &str) -> Result<Vec<Identity>, String> {
    let mut identities = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let id = Identity::from_str(line)
            .map_err(|e| format!("line is not an age secret key: {e}"))?;
        identities.push(id);
    }
    if identities.is_empty() {
        return Err("no identity in file".into());
    }
    Ok(identities)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_file_parsing_skips_comments_and_blanks() {
        let id = Identity::generate_x25519();
        use age::secrecy::ExposeSecret;
        let text = format!(
            "# created: today\n\
             \n\
             # public key: {}\n\
             {}\n",
            id.to_public(),
            id.to_secret_string().expose_secret()
        );
        let parsed = parse_identity_file(&text).expect("parses");
        assert_eq!(parsed.len(), 1);
        assert_eq!(
            parsed[0].to_public().to_string(),
            id.to_public().to_string()
        );
    }

    #[test]
    fn identity_file_with_no_keys_is_an_error() {
        assert!(parse_identity_file("# only comments\n").is_err());
        assert!(parse_identity_file("").is_err());
        assert!(parse_identity_file("not-a-key\n").is_err());
    }

    #[test]
    fn upgrade_set_is_own_plus_legacy_deduplicated() {
        // §9.2: the set an upgrade records is own identities' recipients
        // plus the legacy list, each key once.
        let own = Identity::generate_x25519();
        let other = Identity::generate_x25519();
        let settings = Settings {
            git_dir: PathBuf::from("/nonexistent"),
            identity_path: PathBuf::from("/nonexistent/key.txt"),
            identities: vec![own.clone()],
            legacy_recipients: vec![other.to_public(), own.to_public(), other.to_public()],
            chunk_bytes: 1,
        };
        let set: Vec<String> = settings
            .writer_config()
            .upgrade_set()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            set,
            vec![own.to_public().to_string(), other.to_public().to_string()]
        );
    }
}
