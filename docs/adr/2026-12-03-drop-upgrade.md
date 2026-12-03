# `upgrade` and `sealed.recipients` are removed; `rekey` covers old vaults

- Status: Accepted
- Date: 2026-12-03
- Sources: release history (0.1.0 on 2026-09-05, 0.3.0 on 2026-09-15); FORMAT.md §9.2, §9.3; a design review on 2026-12-03 (summary in the pull request for issue #1); the user's decision on 2026-12-03 (their vaults all record their keys)

## Context
`upgrade` records the key list of a vault made by 0.1.x/0.2.x (FORMAT.md §9.2). It reads `sealed.recipients` and `sealed.allow-recipient-shrink`, which exist only for that. Those tools were current for ten days. After a move to version 3 the legacy path even gives wrong advice: a leftover `sealed.recipients` makes a write fail with "enroll this classic key", and a version 3 vault refuses that.

## Decision
- `upgrade` becomes a stub for one release. It points to `rekey`, which records the key list in its place.
- `rekey` works on a vault without recorded keys (§9.3 allows it), because the user names every key. With post-quantum keys the vault goes straight to version 3; with classic keys it stays version 2, as `upgrade` would have left it.
- `sealed.recipients` and `sealed.allow-recipient-shrink` are no longer read. If one is still set, the tool prints a one-line note that it is ignored.
- FORMAT.md keeps §9.2: it is a format rule, and other implementations may still offer it.

## Alternatives
- Keep `upgrade`: rejected. It is one more command and one more config path for a ten-day window.
- Fold `upgrade` into `rekey` with its stale-config check: not needed. The check guards against a forgotten config list, and `rekey` takes no list from config.

## Consequences
- A 0.2.x vault that must stay classic is rekeyed with classic keys, made with `age-keygen` (our `keygen` makes only post-quantum keys).
- notedog keeps its own `upgrade` until its next change. Its per-journal legacy list can go the same way.
