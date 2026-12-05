# `rekey --apply` runs the plan; `--yes` stays for accepting a risk

- Status: Accepted
- Date: 2026-12-05
- Sources: the user's decisions on 2026-12-05, after running `rekey` on a test vault; README "Commands"

## Context
`rekey` shows a plan and writes nothing; its flag was `--yes`. `revoke` (this device's own key) and `forget` also take `--yes`, but there it answers a warning: "yes, I accept the risk". `rekey` never asks or warns that way: its flag means "now do the plan". One name for two meanings reads badly.

## Decision
- `rekey` takes `--apply`: run the plan it showed.
- `revoke` and `forget` keep `--yes`: accept the risk the warning names.
- The flags are not aliases. A swapped one (`rekey --yes`, `forget --apply`, `revoke --apply`) is refused with "Did you mean …?" and a one-line reason, not the whole usage text, and nothing runs.

## Alternatives
- `--apply` everywhere, with `--yes` kept as an alias on `revoke` and `forget`: built, then dropped by the user the same day. "Apply" does not fit "yes, I accept the risk".
- `--yes` everywhere (as before): rejected; `rekey` asks nothing, so "yes" answers no question.

## Consequences
- Two flags to learn, each with one meaning; the did-you-mean message covers a mix-up.
- Amends [2026-12-03-rekey-and-keygen](2026-12-03-rekey-and-keygen.md), which named `rekey`'s flag `--yes`.
