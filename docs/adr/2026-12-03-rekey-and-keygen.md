# `rekey` replaces the whole key list; `keygen` makes post-quantum keys

- Status: Accepted (amended by 2026-12-05-apply-flag)
- Date: 2026-12-03
- Sources: issue #1; FORMAT.md §9.3 and note 9c; a design review on 2026-12-03 (summary in the pull request for issue #1); the user's decisions on 2026-12-03

## Context
Moving a vault to post-quantum keys replaces every key at once (FORMAT.md §9.3). `enroll` and `revoke` change one key, so they cannot do it. Post-quantum recipients are about 1,960 characters, too long to paste or compare. Older distributions ship an `age-keygen` without `-pq`. The user asked to keep the number of commands small.

## Decision
- **`rekey <key-or-file>... [--yes]`** replaces the whole list in one compaction. The result's version is the one FORMAT.md §5 assigns to the keys: `rekey` is the one path for every future change of algorithm, not a post-quantum command.
  - Without `--yes` it only prints the plan: old and new versions, old and new counts, and each key by fingerprint. The recovery key is named as the one people forget.
  - A smaller set needs `--yes` plus a confirmation that names both counts (§9.3).
  - It adds this device's own key of the new type, and refuses if there is none ("run `keygen` first"). It never writes a key file itself.
- **`keygen [-o file]`** makes a post-quantum identity. By default it appends to the `sealed.identity` file. stdout gets only the public key, so `keygen >> keys.txt` works; everything else goes to stderr.
- `enroll` and `rekey` take a key or a file in age's recipients-file shape (one key per line, `#` comments); `-` is stdin.
- When the identity file holds both kinds, a new vault starts with the post-quantum key.
- `enroll` of a key of the wrong version is refused, and the error points to `rekey`.
- On a version 3 vault, only post-quantum identities are used. The tool reminds the user to delete a classic identity once every vault of the repository is version 3.

## Alternatives
- One "set the key list" command instead of `enroll`/`revoke`/`rekey`: rejected. Every add would need every key in full, and the command that can lock out every device would look like the everyday one.
- `keys add/remove/replace/new` subcommands: rejected. Same ideas, new names, churn in docs and notedog.
- `rekey` making a key when the device has none: rejected. A command that quietly writes a secret key file is a surprise.
- Collecting new keys through the vault: rejected, see FORMAT.md §10 and note 9c.

## Consequences
- Seven commands: `info`, `keygen`, `enroll`, `revoke`, `rekey`, `compact`, `forget`. `upgrade` goes away (2026-12-03-drop-upgrade).
- The migration is: update every device, `keygen` on each, collect the lines in one file, `rekey` on one device.
