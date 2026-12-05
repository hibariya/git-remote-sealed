# Post-quantum keys come from the age crate's own type

- Status: Accepted
- Date: 2026-12-03
- Sources: issue #1; age crate 0.13.0 CHANGELOG (released 2026-12-01: `age::pq`, `legacy` features, deprecations); the age 0.13.0 source (`src/native/pq.rs`, `src/protocol.rs`, `src/format.rs`); a design review on 2026-12-03 (summary in the pull request for issue #1); an outside opinion the user shared on 2026-12-03 (explore a high-entropy symmetric-key mode); the user's decisions on 2026-12-03

## Context
Vaults wrap every file key with X25519 only. Encrypted git history is a typical "store now, decrypt later" target, so we want post-quantum keys. FORMAT.md design goal 2 says: no custom cryptography.
age 0.13.0 adds a native hybrid type, ML-KEM-768 + X25519 (`age1pq1…` recipients, `AGE-SECRET-KEY-PQ-1…` identities, stanza tag `mlkem768x25519`). Go `age` 1.3.0 and later reads the same files, which keeps Appendix A's recovery with stock tools.

## Decision
We use `age::pq::{Identity, Recipient}` from the age crate, version 0.13, still pinned exactly.
- We write no cryptographic code. The format work (version 3, FORMAT.md §5, §9.3) is bookkeeping around age's types.
- We turn on the `legacy` feature explicitly. It gates X25519, which version 2 vaults still need, and age says it will be off by default in a later release.
- age 0.13 marks the X25519 recipient and key generation as deprecated. We allow that warning where X25519 is used, so the clippy gate (`-D warnings`) stays on for everything else.
- MSRV becomes 1.87. The build image uses 1.94.
- An age header is read by our own line check first, capped at 64 KiB and 64 stanzas, and only then parsed by age's buffered parser. age 0.13's `Decryptor::new` re-parses the header from its start for every chunk it reads, so a host-made header of 1 MiB took minutes to hours, and shapes just under the cap 0.7 to 2.8 s (measured in notedog on 2026-12-04, release build). A writer refuses a file its own reader would refuse. notedog's phone uses the same two numbers (the user's decision on 2026-12-04 there), so neither writes what the other refuses.

## Alternatives
- Wait for a later 0.13.x: rejected. Nothing on the branch ships before the review and the release; we can bump the pin before then.
- A post-quantum plugin, or our own ML-KEM construction: rejected. Both add code age already has, and a plugin is not "stock tools".
- age's other post-quantum type, `age1tagpq1…` (encrypt-only, for hardware keys): not now. This tool cannot decrypt with it, and §5 fails closed on unlisted types, so adding it later is a format change.
- A shared-secret vault mode (every file encrypted to one long random secret, so no ML-KEM or X25519 assumption at all): rejected. In age the only symmetric recipient is the passphrase type (`scrypt`), and age refuses to combine it with any other recipient (`MixedRecipientAndPassphrase`). Every device would hold the same secret: keys would move between devices, and per-device `revoke` would be gone. Our own symmetric recipient type breaks design goal 2. The hybrid type covers most of the concern: breaking it needs breaking both ML-KEM-768 and X25519.

## Consequences
- New dependency majors come with 0.13 (`curve25519-dalek` 5, `rand` 0.10, `ml-kem`, `hpke`). The binary grows; size not measured yet.
- notedog's engine uses Jagged, which has no post-quantum type. It must read version 3 before any vault converts. That decision lives in the notedog repository.
- Revisit the shared-secret mode if age gets a symmetric recipient type that combines with others.
- About 40 post-quantum (or 60 classic) keys per vault. FORMAT.md sets no limit; this is ours. Raise both implementations together if anyone needs more.
