//! `keygen` (the rekey-and-keygen ADR): add a post-quantum identity to an
//! identity file. Older distributions ship an `age-keygen` without `-pq`,
//! so the tool makes the key itself.
//!
//! - The file keeps every line it had; the new key is appended. A missing
//!   file is created. Either way the result is mode 0600 and written
//!   atomically (`durable::write_secret_file`).
//! - A file that already holds a post-quantum key gets no second one: a
//!   device needs one, and `rekey` adds every own key of the vault's kind.
//!   The existing key's public half is returned instead, so running
//!   `keygen` again is how a device prints its key once more.
//! - A file this tool cannot parse is left alone: appending to it would
//!   hide the problem until the next read.

use std::io;
use std::path::{Path, PathBuf};

use crate::keys::{Identity, Kind, Recipient};
use crate::settings::parse_identity_file;

/// What `add_pq_identity` did.
#[derive(Debug)]
pub enum Keygen {
    /// A new post-quantum identity was appended; its public key.
    Added(Recipient),
    /// The file already held one; its public key. Nothing was written.
    Existing(Recipient),
}

#[derive(Debug)]
pub enum KeygenError {
    /// The file exists but is not an identity file this tool reads.
    Unreadable {
        path: PathBuf,
        detail: String,
    },
    Io {
        path: PathBuf,
        error: io::Error,
    },
}

impl std::fmt::Display for KeygenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeygenError::Unreadable { path, detail } => write!(
                f,
                "{} is not an identity file this tool reads ({detail}); nothing written. \
                 Fix it, or give another file with -o",
                path.display()
            ),
            KeygenError::Io { path, error } => {
                write!(f, "cannot write {}: {error}", path.display())
            }
        }
    }
}

impl std::error::Error for KeygenError {}

/// Add a post-quantum identity to the identity file at `path`.
pub fn add_pq_identity(path: &Path) -> Result<Keygen, KeygenError> {
    // A symlinked identity file stays a symlink: write where it points.
    let path = match std::fs::canonicalize(path) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => path.to_path_buf(),
        Err(error) => {
            return Err(KeygenError::Io {
                path: path.to_path_buf(),
                error,
            })
        }
    };
    let existing = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(KeygenError::Io { path, error }),
    };
    let holds_keys = existing
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('#'));
    if holds_keys {
        let identities =
            parse_identity_file(&existing).map_err(|detail| KeygenError::Unreadable {
                path: path.clone(),
                detail,
            })?;
        if let Some(pq) = identities.iter().find(|i| i.kind() == Kind::Pq) {
            return Ok(Keygen::Existing(pq.to_public()));
        }
    }

    let identity = Identity::generate_pq();
    let public = identity.to_public();
    let mut text = existing;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!(
        "# created by git-remote-sealed keygen\n# public key: {public}\n{}\n",
        crate::keys::expose(&identity.to_secret_string())
    ));
    crate::durable::write_secret_file(&path, text.as_bytes())
        .map_err(|error| KeygenError::Io { path, error })?;
    Ok(Keygen::Added(public))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sealed-keygen-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn keygen_appends_once_and_keeps_what_was_there() {
        let dir = scratch("append");
        let path = dir.join("key.txt");
        let classic = Identity::generate_x25519();
        // No trailing newline: the new key still starts on its own line.
        let before = format!(
            "# mine\n{}",
            crate::keys::expose(&classic.to_secret_string())
        );
        std::fs::write(&path, &before).expect("write");

        let Keygen::Added(first) = add_pq_identity(&path).expect("keygen") else {
            panic!("expected a new key");
        };
        assert_eq!(first.kind(), Kind::Pq);
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.starts_with(&before), "{text}");
        let ids = parse_identity_file(&text).expect("parses");
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[1].to_public().to_string(), first.to_string());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Again: the same key back, nothing written.
        let Keygen::Existing(again) = add_pq_identity(&path).expect("keygen") else {
            panic!("expected the existing key");
        };
        assert_eq!(again.to_string(), first.to_string());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
    }

    #[test]
    fn keygen_creates_a_missing_file_and_refuses_an_unreadable_one() {
        let dir = scratch("create");
        let path = dir.join("new.txt");
        assert!(matches!(add_pq_identity(&path), Ok(Keygen::Added(_))));
        assert_eq!(
            parse_identity_file(&std::fs::read_to_string(&path).expect("read"))
                .expect("parses")
                .len(),
            1
        );

        let bad = dir.join("bad.txt");
        std::fs::write(&bad, "not a key\n").expect("write");
        let err = add_pq_identity(&bad).expect_err("refused");
        assert!(err.to_string().contains("nothing written"), "{err}");
        assert_eq!(std::fs::read_to_string(&bad).expect("read"), "not a key\n");

        let nodir = dir.join("missing-dir").join("key.txt");
        assert!(add_pq_identity(&nodir).is_err());
        assert!(!dir.join("missing-dir").exists());
    }

    #[cfg(unix)]
    #[test]
    fn keygen_writes_through_a_symlink() {
        let dir = scratch("link");
        let real = dir.join("real.txt");
        std::fs::write(
            &real,
            format!(
                "{}\n",
                crate::keys::expose(&Identity::generate_x25519().to_secret_string())
            ),
        )
        .expect("write");
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        add_pq_identity(&link).expect("keygen");
        assert!(std::fs::symlink_metadata(&link)
            .expect("meta")
            .file_type()
            .is_symlink());
        assert_eq!(
            parse_identity_file(&std::fs::read_to_string(&real).expect("read"))
                .expect("parses")
                .len(),
            2
        );
    }
}
