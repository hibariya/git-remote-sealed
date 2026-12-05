# Changelog

## 0.4.0 (unreleased) — post-quantum vaults

Vaults can now use post-quantum keys (age's ML-KEM-768 + X25519). A
vault with them is format version 3. Someone who keeps a copy of your
vault today cannot read it later with a quantum computer.
See [the decision record](docs/adr/2026-12-03-age-native-post-quantum.md).

- `keygen` makes a post-quantum key. A new vault starts post-quantum
  when your identity file has one, and warns when it does not.
- `rekey` replaces the whole key list. Post-quantum keys move the vault
  to version 3. It shows the plan first; `--apply` does it. Every argument
  is a key; with more than one `sealed::` remote, name one with
  `--remote`. The steps are in the README, "Moving a vault to
  post-quantum keys".
- Keys are shown by a short fingerprint (`uci5-27qo-5hlc-w5ix`), and
  commands take keys from a file or stdin. `revoke` takes a fingerprint.
- A host can no longer make a fetch spin on a huge age header. A
  header over 64 KiB or 64 stanzas is refused before age parses it, and
  age parses the rest with its fast parser. That is about 40
  post-quantum devices per vault; a write that would go over refuses
  too. notedog's phone uses the same limits.
- Once every vault of a repository is version 3, `info` reminds you to
  delete the classic key.

Breaking:

- 0.3.x cannot read a version 3 vault. Update every device before you
  run `rekey`, and before you make a new vault after `keygen` (it starts
  at version 3). 0.3.x and 0.4.0 can still share a version 2 vault.
- `upgrade` is gone; `rekey` records the keys of a 0.2.x vault instead.
  See [the decision record](docs/adr/2026-12-03-rekey-and-keygen.md).
- `info` prints this device's key as `recipient:  <fingerprint>  classic
  (this device): <key>`. A script that read the key from that line
  needs the part after the colon.
- `sealed.recipients` and `sealed.allow-recipient-shrink` are no longer
  read. A value left behind prints a note.
- A file encrypted to more than about 60 classic or 40 post-quantum
  keys is refused (the header limit above).
- A vault never goes back to version 2. A classic-only vault is a new
  vault, pushed with an identity file that holds only the classic key.

## 0.3.3 — old copies of the vault no longer pile up on disk

The local copy of the vault (`.git/sealed/urls/*/mirror.git`) no longer
keeps every old generation. A compaction, `enroll`, or `revoke` now cleans
it up right away, and when another device did one, the next fetch or
push does. Before, each of those left a full old copy of the repository
on disk forever.
See [the decision record](docs/adr/2026-10-24-mirror-gc-on-replaced-generation.md).

Nothing else changed. Vaults, the data each device keeps, and the
commands are the same as in 0.3.2, and devices on 0.3.2 and 0.3.3 can
use the same vault. A device that already holds old copies is cleaned at
the next compaction.

## 0.3.2 — a security fix for rejected pushes

If you do not fully trust your host, please upgrade every device.

A dishonest host could make a device accept a wrong version of the
vault. The host rejects one of the device's pushes on purpose. After
that rejection, the device forgot part of what it had already checked.
The host could then show it a version that disagrees with what it saw
before, and the device did not notice. (In the format's terms: it
accepted a manifest that binds an already-confirmed sequence number to
different content, which FORMAT.md §7.4 forbids.)

This needs a dishonest host and unlucky timing between two devices, so
it is unlikely. But the format promises to catch it. Now the device
keeps what it checked, and refuses such a version with the error
"vault forked: a different manifest with the already-seen counter N".

Nothing else changed. Vaults, the data each device keeps, and the
commands are the same as in 0.3.1, and devices on 0.3.1 and 0.3.2 can
use the same vault. A device still on 0.3.1 is not protected until it
upgrades.

The formal models:

- `spec/sealed_v2.qnt` is renamed to `spec/protocol_core.qnt`.
- A second model, `spec/protocol.qnt`, is written from the code. It
  covers more of it, including recipients, URL bindings, and every
  result a push can get. It is what found this bug. `spec/README.md`
  explains both models; `spec.sh` still checks only
  `protocol_core.qnt`.

## 0.3.1 — fixes from a review of 0.3.0

The declared-vs-actual recipient check:

- A vault whose manifest declares a different set than it is encrypted
  to can be repaired: `git-remote-sealed compact --repair` rewrites it
  encrypted to the declared set. Before, every command refused such a
  vault, including the ones the error told you to run.
- The check now compares recipient stanzas by type. A stanza of a type
  no `recipient` line declares (a plugin key) is a mismatch; before,
  only the X25519 count was compared and an extra plugin stanza passed.
- The check runs after the rollback and vault-identity checks, so a
  replayed generation is reported as a rollback, not as a writer bug.

`upgrade --yes` now records a set smaller than the vault is encrypted
to, for a lost device, and says which count it dropped. Before, a
0.2.x user who had lost a device had no way to upgrade: every other
write was refused until the upgrade, and the upgrade refused the
smaller set. A larger set is still refused.

The old `sealed.recipients` setting:

- The first push to a new vault, refused because a leftover (usually
  global) `sealed.recipients` named another device, now says what to
  do: remove the entry, push, then `enroll` the key. README says in
  which order to upgrade old vaults and delete the setting.
- `revoke <key>` no longer fails when `sealed.recipients` still names
  that key. It proceeds and asks you to remove the entry.
- The "ignored since 0.3.0" warning prints once per command, not once
  per retry.
- A leftover `sealed.allow-recipient-shrink` gets a warning naming
  `revoke` as its replacement, instead of being ignored in silence.

Command-line:

- `info` prints the identity, this device's key and the pin before it
  contacts the vault, so the key to enroll elsewhere shows even when the
  remote is unreachable or another command holds the lock.
- The "written before recipients were recorded" refusal names every
  write it applies to (push, enroll, revoke, compact), not only push.
- A flag a command does not take (`info --yes`, `compact --yes`) is a
  usage error again.

## 0.3.0 — recipients are recorded in the vault

The set of keys a vault is encrypted to now lives inside the encrypted
manifest, as `recipient` lines. Every device learns the full set when
it reads the vault, so per-device recipient lists are gone. Readers
check that the manifest's age header agrees with what it declares.

New commands:

    git-remote-sealed enroll <age1...>   add a key and compact, so the
                                         whole history becomes readable
    git-remote-sealed revoke <age1...>   remove a key and compact
                                         (--yes to remove this device's own)
    git-remote-sealed upgrade            bring an existing vault up to
                                         what this version writes

`info` prints the recipients the vault records, this device marked.

Removed configuration:

    sealed.recipients              replaced by enroll/revoke
    sealed.allow-recipient-shrink  replaced by revoke

Upgrading an existing vault:
Run `git-remote-sealed upgrade` once per vault, from any device that
can read it. Reads work without it; a push to a not-yet-upgraded vault
is refused and tells you to run it. The recorded set is this device's
identity plus `sealed.recipients`, and it must match the number of keys
the vault is already encrypted to. A mismatch is refused with both
counts, so a stale global entry cannot be sealed in by accident.
Afterwards remove `sealed.recipients`; a key listed there but not in
the vault is refused on write, use `enroll` instead.

Mixed versions:
A vault written by 0.3.0 still reads on 0.2.x (clone and fetch work),
but 0.2.x refuses to push to it, as the format requires for unknown
manifest lines. Upgrade each device before it pushes again.

Format:
Still format 2. `recipient` is a 2.x line-type extension; see
FORMAT.md §5, §7.2, §9.1, §9.2 and Appendix B.

## 0.2.1

See the release notes on GitHub for 0.2.1 and earlier.
