# No shared-secret vault mode

- Status: Rejected
- Date: 2026-12-03
- Sources: an outside opinion the user shared on 2026-12-03 (explore a high-entropy symmetric-key mode); age 0.13.0 `src/format.rs` and `src/protocol.rs` (`MixedRecipientAndPassphrase`); the user's decision on 2026-12-03

## Context
A vault could avoid public-key cryptography entirely: every file encrypted to one long random secret. Its appeal is depending on no ML-KEM or X25519 assumption at all.

## Decision
We do not add it. In age the only symmetric recipient is the passphrase type (`scrypt`), and age refuses to combine it with any other recipient. So every device would hold the same secret. That breaks the rule that keys never move between devices: no per-device `revoke`, and the secret has to be copied to each new device.

## Alternatives
- Build our own symmetric recipient type: rejected by FORMAT.md design goal 2 (no custom cryptography).
- The hybrid post-quantum type (2026-12-03-age-native-post-quantum) covers most of the concern: breaking it needs breaking both ML-KEM-768 and X25519.

## Consequences
- Revisit if age gets a symmetric recipient type that combines with others.
