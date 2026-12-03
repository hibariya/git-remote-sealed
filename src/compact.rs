//! §9 compaction: a validated read AND apply (so every manifest sha exists
//! locally — the precondition), ONE `-full` bundle of every manifest ref at
//! `seqfloor + 1` under the §8.4 allocation guard, a tree of only that
//! bundle's file(s) + the rewritten manifest + `sealed-format` + preserved
//! unknown entries, a single PARENTLESS commit, and a compare-and-swap push
//! against the tip observed in step 1; rejection restarts (bounded). A
//! vault whose refs were all deleted compacts into a manifest-only
//! generation (empty bundle list, empty refs, `seqfloor` UNCHANGED,
//! counter + 1, no allocation).
//!
//! Pin persistence follows `writer.rs`: the read's pin is persisted by
//! `apply` (those bundles really were applied), the new binding PENDING
//! before the push, and the advanced pin — with that binding confirmed —
//! after the acknowledgement. §8.4's pending half matters most here: a
//! compaction is one big upload, so an interrupted one used to wedge the
//! vault permanently, and the v1 -> v2 migration IS a compaction.
//!
//! A compaction cannot re-publish a pending bundle the way it might a
//! whole generation: §4.1 requires the LOWEST listed sequence number to
//! carry `-full`, and the compacted list holds exactly one bundle. So it
//! does what §8.4 allocation does everywhere — leaves the pending number
//! unpublished and takes the next one. The new `seqfloor` burns it.
//!
//! Changing the recipient set is a compaction too (§9.1 `enroll` /
//! `revoke`: the rewritten manifest carries the new set and everything is
//! encrypted to it), and so is replacing the whole set (§9.3 `rekey`:
//! the new set's type decides the version, so this is how a vault moves
//! to version 3, and it records the set of a pre-recipient vault).
//! `SetChange` selects which.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::keys::{Identity, Kind, Recipient};

use crate::bundling::{self, BundleSpec, Stored};
use crate::manifest::{BundleRecord, Manifest, MAX_COUNTER};
use crate::names::{BundleName, MAX_SEQ};
use crate::pinstore::WritePins;
use crate::reader::{self, Inspection, Prepared, RecipientMismatch};
use crate::vaultrepo::{PushOutcome, VaultRepo};
use crate::writer::{
    self, build_commit, preserved_entries, WriteError, WriterConfig, MAX_ATTEMPTS,
    MAX_INDETERMINATE_ATTEMPTS,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactReport {
    pub counter: u64,
    /// The `-full` bundle's sequence number; `None` for a zero-ref
    /// (manifest-only) compaction.
    pub allocated: Option<u64>,
    pub attempts: usize,
    /// The recipient set the new generation declares and is encrypted to.
    pub recipients: BTreeSet<String>,
    /// Its format version (§5): the old one, unless a §9.3 replacement
    /// moved it.
    pub format: u64,
    /// The version of the generation this one replaced.
    pub previous_format: u64,
    /// §5: the mismatch the generation this one replaced had, when this
    /// was a `SetChange::Keep { repair: true }` that found one.
    pub repaired: Option<RecipientMismatch>,
    /// What the user should hear once (see `writer::PushReport`).
    pub warnings: Vec<String>,
}

/// What a compaction does to the recipient set.
#[derive(Debug, Clone)]
pub enum SetChange {
    /// Plain §9: the manifest's set, unchanged. `repair` reads through a
    /// §5 declared-vs-actual mismatch (`reader::inspect_with`) so that the
    /// rewrite — encrypted to the declared set, like any compaction — is
    /// what fixes it.
    Keep { repair: bool },
    /// §9.1: set ∪ {key}.
    Enroll(Recipient),
    /// §9.1: set \ {key}; removing one of this device's own recipients
    /// needs `yes` (the device loses read access to the result). `key` is
    /// the recipient string or its §5 fingerprint: a member of the set is
    /// named by either (a post-quantum key is too long to type).
    Revoke { key: String, yes: bool },
    /// §9.3 (`rekey`): the whole set, named by the user, plus this
    /// device's own key of that type (the rekey ADR). Its type decides the
    /// version. With `confirmed: None` nothing is written: the result is
    /// the `Plan`, which says what would change. With the plan the user saw,
    /// the write proceeds only while every attempt computes that same plan:
    /// a retry that meets a vault another device changed stops, so no key
    /// leaves the vault without the plan having named it.
    Replace {
        keys: Vec<Recipient>,
        confirmed: Option<Plan>,
    },
}

/// What a §9.3 replacement would do: shown before anything is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub from_version: u64,
    pub to_version: u64,
    /// The current set (empty for a pre-recipient vault).
    pub old: BTreeSet<String>,
    pub new: BTreeSet<String>,
    /// How many keys the current manifest ciphertext is encrypted to,
    /// when that can be told (§9.3's count check).
    pub old_count: Option<usize>,
}

impl Plan {
    /// §9.3: fewer keys than the vault is encrypted to now.
    pub fn is_smaller(&self) -> bool {
        self.old_count.is_some_and(|n| self.new.len() < n)
    }
}

/// The result of `compact`: a new generation, or nothing to do (an
/// `enroll` of a key already in the set, a `revoke` of one not in it, an
/// `upgrade` of a vault that already records its set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compaction {
    Done(CompactReport),
    NothingToDo {
        recipients: BTreeSet<String>,
    },
    /// A `Replace` without `yes`: nothing written.
    Planned(Plan),
}

/// §9: compact the vault from the repository at `source_git_dir`, with the
/// recipient set changed per `change`.
pub fn compact(
    vault: &VaultRepo,
    source_git_dir: &Path,
    identities: &[Identity],
    cfg: &WriterConfig,
    change: &SetChange,
) -> Result<Compaction, WriteError> {
    let local_format = writer::preflight(source_git_dir)?;
    let mut last = String::new();
    let mut unreported = 0usize;
    let repair = matches!(change, SetChange::Keep { repair: true });
    for attempt in 1..=MAX_ATTEMPTS {
        // §9.1: fetch, record the tip T, validate and apply as in §6.
        let p = match reader::inspect_with(vault, identities, repair)? {
            Inspection::Empty => return Err(WriteError::EmptyVault),
            Inspection::Vault(p) => p,
        };
        // The set the new generation declares and is encrypted to. Decided
        // per attempt: a retry reads a newer manifest, whose set may differ.
        let warnings = Vec::new();
        let (recipients, format) = match new_set(&p, cfg, change)? {
            Some(set) => set,
            None => {
                return Ok(Compaction::NothingToDo {
                    recipients: p.manifest().recipients.clone(),
                })
            }
        };
        let declared: BTreeSet<String> = recipients.iter().map(ToString::to_string).collect();
        let m = p.manifest();
        if let SetChange::Replace { confirmed, .. } = change {
            // §9.3: show the set by fingerprint before recording it. Nothing
            // was applied or pinned: this read was listing-only.
            let plan = Plan {
                from_version: m.format,
                to_version: format,
                old: m.recipients.clone(),
                new: declared.clone(),
                old_count: p.manifest_stanzas().map(|h| h.total()),
            };
            match confirmed {
                None => return Ok(Compaction::Planned(plan)),
                Some(shown) if *shown != plan => return Err(WriteError::VaultChangedSincePlan),
                Some(_) => {}
            }
        }
        if local_format != m.object_format.as_str() {
            return Err(WriteError::ObjectFormatMismatch {
                vault: m.object_format,
                local: local_format.clone(),
            });
        }
        // Applying persists the read's pin (every listed bundle is now
        // applied) and asserts every manifest sha exists locally (§6.6) —
        // §9's precondition.
        reader::apply(vault, source_git_dir, &p)?;
        let tip = p.tree().commit.clone();
        let branch = p.tree().branch.clone();

        let counter = m
            .counter
            .checked_add(1)
            .filter(|c| *c <= MAX_COUNTER)
            .ok_or(WriteError::CounterExhausted)?;
        let mut manifest = Manifest {
            // §9.1: a set change keeps the version; §9.3 sets it.
            format,
            object_format: m.object_format,
            vault_id: m.vault_id.clone(),
            counter,
            seqfloor: m.seqfloor,
            recipients: declared.clone(),
            bundles: Default::default(),
            // Documented choice: a manifest-only generation carries no HEAD
            // line (there is no ref for it to name).
            head: None,
            refs: Default::default(),
        };
        // §8.4: `apply` already persisted the read's pin, whose pending half
        // `validate_and_advance` settled against this manifest. Every pin
        // decision of this write: see `WritePins`.
        let mut pins = WritePins::for_compaction(p.next_pin());
        let scratch = vault.scratch_dir()?;
        let mut stored = Stored {
            digest: String::new(),
            chunks: None,
            blobs: Vec::new(),
        };
        let mut allocated: Option<u64> = None;

        if !m.refs.is_empty() {
            // §9.2: one -full bundle of every manifest ref, real names and a
            // HEAD entry, at seqfloor + 1 under the allocation guard.
            let first = m
                .seqfloor
                .checked_add(1)
                .filter(|s| *s <= MAX_SEQ)
                .ok_or(WriteError::SequenceExhausted)?;
            let seq = pins.allocate(first)?;
            let refs: Vec<(String, String)> =
                m.refs.iter().map(|(n, s)| (n.clone(), s.clone())).collect();
            let bundle = bundling::create(
                source_git_dir,
                m.object_format,
                &scratch,
                &BundleSpec {
                    refs: &refs,
                    head: m.head.as_deref(),
                    excludes: &[],
                },
            )?;
            let name = BundleName::new(seq, true, None)?;
            let encrypted = bundling::encrypt_and_store(
                vault,
                &bundle,
                &recipients,
                name,
                cfg.chunk_bytes,
                &scratch,
            );
            let _ = fs::remove_file(&bundle);
            stored = encrypted?;
            manifest.bundles.insert(
                seq,
                BundleRecord {
                    seq,
                    full: true,
                    digest: stored.digest.clone(),
                    chunks: stored.chunks,
                },
            );
            manifest.seqfloor = seq;
            manifest.refs = m.refs.clone();
            manifest.head = m.head.clone();
            pins.bind(seq, &stored.digest);
            allocated = Some(seq);
        }

        // §9.3: only the new bundle's files, the manifest, sealed-format,
        // preserved unknown entries; a single parentless commit.
        let preserved = preserved_entries(&p.tree().entries, false);
        let (commit, manifest_digest) =
            build_commit(vault, &manifest, &recipients, &stored, &preserved, None)?;

        if let Some(pin) = pins.before_push() {
            vault.save_pin(&pin)?;
        }

        // §9.4: compare-and-swap against T; never a plain force.
        match vault.push_commit(&commit, &branch, Some(&tip))? {
            PushOutcome::Accepted => {
                vault
                    .save_pin(&pins.on_ack(&manifest, &manifest_digest))
                    .map_err(WriteError::AckedButPinNotSaved)?;
                vault.adopt_compaction(&commit);
                return Ok(Compaction::Done(CompactReport {
                    counter,
                    allocated,
                    attempts: attempt,
                    recipients: declared,
                    format,
                    previous_format: m.format,
                    repaired: p.recipient_mismatch().cloned(),
                    warnings,
                }));
            }
            PushOutcome::Rejected(summary) => {
                // §8.5 definitive: withdraw the binding before the retry.
                if let Some(pin) = pins.on_reject() {
                    vault.save_pin(&pin)?;
                }
                last = summary;
            }
            PushOutcome::Indeterminate(summary) => {
                // §8.5: no ref-level verdict — the compaction may have
                // landed. Keep the binding PENDING; the next read settles
                // it. L5: each such attempt costs a sequence number, and a
                // compaction is the biggest upload there is, so retrying
                // into the same dropped connection is the worst place to
                // spend them. Stop and report the unknown outcome.
                unreported += 1;
                if unreported >= MAX_INDETERMINATE_ATTEMPTS {
                    return Err(WriteError::Unreported { last: summary });
                }
                last = summary;
            }
        }
    }
    Err(WriteError::Rejected {
        attempts: MAX_ATTEMPTS,
        last,
    })
}

/// The recipient set the new generation gets and its version, or `None`
/// when the change is already in effect.
fn new_set(
    p: &Prepared,
    cfg: &WriterConfig,
    change: &SetChange,
) -> Result<Option<(Vec<Recipient>, u64)>, WriteError> {
    // §7.3 first, whatever the change: a manifest with unknown lines is not
    // rewritten by anyone.
    if p.writer_must_be_read_only() {
        return Err(WriteError::ReadOnlyVault);
    }
    let m = p.manifest();
    if let SetChange::Replace { keys, .. } = change {
        return replacement(m, cfg, keys);
    }
    // §5/§8: every other change is refused on a pre-recipient vault; §9.3
    // comes first.
    if m.is_pre_recipient() {
        return Err(writer::pre_recipient_refusal(p));
    }
    let mut set: BTreeSet<String> = m.recipients.clone();
    match change {
        SetChange::Keep { .. } => {}
        SetChange::Enroll(key) => {
            // §9.1 keeps the version, so the key must be of the vault's type.
            if Kind::for_version(m.format) != Some(key.kind()) {
                return Err(WriteError::WrongKindForVault {
                    fingerprint: key.fingerprint(),
                    key: key.kind(),
                    vault_version: m.format,
                });
            }
            if !set.insert(key.to_string()) {
                return Ok(None);
            }
        }
        SetChange::Revoke { key, yes } => {
            let Some(key_s) = set
                .iter()
                .find(|r| *r == key || crate::keys::fingerprint(r) == *key)
                .cloned()
            else {
                return Ok(None);
            };
            set.remove(&key_s);
            // §9.1: the new set MUST be non-empty.
            if set.is_empty() {
                return Err(WriteError::EmptyRecipientSet);
            }
            // §9.1: removing the writer's own recipient is allowed, but
            // implementations SHOULD require explicit confirmation.
            let own = cfg.own_recipients.iter().any(|r| r.to_string() == key_s);
            if own && !*yes {
                return Err(WriteError::RevokeOwnKeyNeedsYes {
                    key: crate::keys::fingerprint(&key_s),
                });
            }
        }
        SetChange::Replace { .. } => unreachable!("returned above"),
    }
    // Every member is the manifest's (§5: whom to encrypt to) or the
    // change's key, an age recipient either way; parsing the set is what
    // refuses a manifest member this implementation cannot encrypt to.
    Ok(Some((writer::recipients_of(&set)?, m.format)))
}

/// §9.3: the new set is the keys named plus this device's own key of their
/// type; one type; its version never lower than the vault's; equal set
/// and version write nothing.
fn replacement(
    m: &Manifest,
    cfg: &WriterConfig,
    keys: &[Recipient],
) -> Result<Option<(Vec<Recipient>, u64)>, WriteError> {
    let kinds: BTreeSet<Kind> = keys.iter().map(Recipient::kind).collect();
    let kind = match kinds.len() {
        // No key named at all: the set is this device's own key only, of
        // the vault's type.
        0 => Kind::for_version(m.format).unwrap_or(Kind::X25519),
        1 => *kinds.iter().next().expect("one kind"),
        _ => return Err(WriteError::MixedKinds),
    };
    let own = cfg.own_of_kind(kind);
    if own.is_empty() {
        return Err(WriteError::NoOwnKeyOfKind(kind));
    }
    let to = kind.version();
    if to < m.format {
        return Err(WriteError::LowerVersion { from: m.format, to });
    }
    let set: BTreeSet<String> = own.iter().chain(keys).map(ToString::to_string).collect();
    if set == m.recipients && to == m.format {
        return Ok(None);
    }
    Ok(Some((writer::recipients_of(&set)?, to)))
}
