# `rekey` replaces the whole key list, `keygen` makes post-quantum keys, and `upgrade` is removed

- Status: Accepted
- Date: 2026-12-03
- Sources: issue #1; release history (0.1.0 on 2026-09-05, 0.3.0 on 2026-09-15); FORMAT.md §9.2, §9.3 and note 9c; a design review on 2026-12-03 (summary in the pull request for issue #1); the user's decisions on 2026-12-03 (their vaults all record their keys) and on 2026-12-05 (the flag names, after running `rekey` on a test vault)

## Context
Moving a vault to post-quantum keys replaces every key at once (FORMAT.md §9.3). `enroll` and `revoke` change one key, so they cannot do it. Post-quantum recipients are about 1,960 characters, too long to paste or compare. Older distributions ship an `age-keygen` without `-pq`. The user asked to keep the number of commands small.
`upgrade` records the key list of a vault made by 0.1.x/0.2.x (§9.2), from `sealed.recipients` and `sealed.allow-recipient-shrink`. Those tools were current for ten days, and after a move to version 3 that path gives wrong advice ("enroll this classic key", which a version 3 vault refuses).

## Decision
- **`rekey <key-or-file>... [--apply]`** replaces the whole list in one compaction. The result's version is the one FORMAT.md §5 assigns to the keys: `rekey` is the one path for every future change of algorithm, not a post-quantum command.
  - Without `--apply` it only prints the plan: old and new versions, old and new counts, and each key by fingerprint. The recovery key is named as the one people forget. `--apply` runs that plan. For a smaller set the plan names both counts, and `--apply` is the confirmation §9.3 asks for.
  - It adds this device's own key of the new type, and refuses if there is none ("run `keygen` first"). It never writes a key file itself.
  - It works on a vault without recorded keys (§9.3 allows it), because the user names every key. So it replaces `upgrade`: with classic keys the vault stays version 2, as `upgrade` would have left it.
- **`--apply` and `--yes` mean different things and are not aliases.** `--apply` runs a plan (`rekey`). `--yes` accepts the risk a warning names (`revoke` of this device's own key, `forget`), as in 0.3.x. A swapped flag is refused with "Did you mean …?" and a one-line reason, and nothing runs.
- **`keygen [-o file]`** makes a post-quantum identity. By default it appends to the `sealed.identity` file. stdout gets only the public key, so `keygen >> keys.txt` works; everything else goes to stderr.
- `enroll` and `rekey` take a key or a file in age's recipients-file shape (one key per line, `#` comments); `-` is stdin. `enroll` of a key of the wrong version is refused, and the error points to `rekey`.
- When the identity file holds both kinds, a new vault starts with the post-quantum key. On a version 3 vault, only post-quantum identities are used. The tool reminds the user to delete a classic identity once every vault of the repository is version 3.
- **`upgrade`** becomes a stub for one release that points to `rekey`. `sealed.recipients` and `sealed.allow-recipient-shrink` are no longer read; a value left behind prints a one-line note. FORMAT.md keeps §9.2: other implementations may still offer it.

## Alternatives
- One "set the key list" command instead of `enroll`/`revoke`/`rekey`: rejected. Every add would need every key in full, and the command that can lock out every device would look like the everyday one.
- `keys add/remove/replace/new` subcommands: rejected. Same ideas, new names, churn in docs and in the phone app.
- `rekey` making a key when the device has none: rejected. A command that quietly writes a secret key file is a surprise.
- Collecting new keys through the vault: rejected, see FORMAT.md §10 and note 9c.
- Keep `upgrade`, or fold it into `rekey` with its stale-config check: rejected. It is one more command and config path for a ten-day window, and `rekey` takes no list from config.
- `--yes` for `rekey` too: rejected; `rekey` asks nothing, so "yes" answers no question. `--apply` everywhere with `--yes` as an alias: built, then dropped on 2026-12-05, because "apply" does not fit "yes, I accept the risk".

## Consequences
- Seven commands: `info`, `keygen`, `enroll`, `revoke`, `rekey`, `compact`, `forget`.
- The migration is: update every device, `keygen` on each, collect the lines in one file, `rekey` and then `rekey --apply` on one device.
- A 0.2.x vault that must stay classic is rekeyed with classic keys made with `age-keygen` (our `keygen` makes only post-quantum keys).
- Two flags to learn, each with one meaning; the did-you-mean message covers a mix-up.
- The phone app keeps its own `upgrade` until its next change. Its per-journal legacy list can go the same way.
