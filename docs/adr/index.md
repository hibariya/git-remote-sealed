# Architecture decision records

One file per decision: **what** we chose and **why**. They cover how this implementation works. The format itself is defined in [FORMAT.md](../FORMAT.md), and the reasons behind its rules are in [DESIGN-NOTES.md](../DESIGN-NOTES.md); a format change goes there, not here.

## Writing a new one

Add an ADR in the same change as the code it describes.

- File: `YYYY-MM-DD-short-slug.md`, dated the day the decision was made (a backfilled one gets its historical date). Add one line to the list below, newest first.
- Never rewrite an old ADR. To change a decision, write a new one and set the old one's Status to `Superseded by YYYY-MM-DD-slug` (or `Accepted (amended by YYYY-MM-DD-slug)` for a partial change).
- Every "why" needs a source: a doc, a commit, an issue, or a measurement. No source → "Rationale not recorded."
- Status: `Proposed` | `Accepted` | `Rejected` | `Deprecated` | `Superseded by YYYY-MM-DD-slug`.
- Short, easy English, about 15–40 lines:

```markdown
# <The decision as a statement>

- Status: Accepted
- Date: YYYY-MM-DD
- Sources: ...

## Context
Why we had to decide.
**Previously:** <only if this replaced an earlier choice>

## Decision
We ...

## Alternatives
- X: rejected because ... (or "None recorded.")

## Consequences
- Costs we accept, follow-ups, related ADRs.
```

## Decisions

- [2026-12-05](2026-12-05-apply-flag.md) `rekey --apply` runs the plan; `--yes` stays for accepting a risk — Accepted
- [2026-12-03](2026-12-03-age-native-post-quantum.md) Post-quantum keys come from the age crate's own type — Accepted
- [2026-12-03](2026-12-03-rekey-and-keygen.md) `rekey` replaces the whole key list; `keygen` makes post-quantum keys — Accepted (amended by 2026-12-05-apply-flag)
- [2026-12-03](2026-12-03-drop-upgrade.md) `upgrade` and `sealed.recipients` are removed; `rekey` covers old vaults — Accepted
- [2026-12-03](2026-12-03-no-shared-secret-mode.md) No shared-secret vault mode — Rejected
- [2026-10-24](2026-10-24-mirror-gc-on-replaced-generation.md) The mirror is gc'd when a compaction replaces the vault's generation — Accepted
