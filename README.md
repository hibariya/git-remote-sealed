# git-remote-sealed

A git remote helper that encrypts your whole repository with [age](https://github.com/filosottile/age) before it reaches the remote.

Your repository stays normal on your machine. The remote (the "vault")
stores only encrypted files. The host (GitHub, or any other git server)
cannot see file contents, file names, branch names, or history.

https://github.com/user-attachments/assets/df1b47c2-99e4-4321-a4c8-40572452bd97

A 51-second demo, with captions and no audio.

## Getting started

Install the helper (see [Installation](#installation)), make a key, and
add a remote with the `sealed::` prefix. Git hands every push and fetch
to the helper.

```shell
# make a post-quantum key pair for this device
git-remote-sealed keygen -o ~/.config/sealed-key.txt

cd my-secret-repo
git config sealed.identity ~/.config/sealed-key.txt
git remote add origin sealed::git@github.com:me/my-secret-repo.git
git push -u origin main
```

The first push creates the vault, encrypted to this device's key only.
The vault itself remembers which keys can read it. There is nothing else
to configure.

Next, add a recovery key. If you lose every key, the data is gone.

```shell
# keep recovery-key.txt somewhere safe, offline
git-remote-sealed keygen -o recovery-key.txt > recovery.pub
git-remote-sealed enroll recovery.pub
```

Post-quantum keys are long (about 1,960 characters), so commands take
them from a file, and show them by a short fingerprint such as
`uci5-27qo-5hlc-w5ix`. Compare fingerprints, not whole keys.

## Adding a device

Keys never move between devices. Each device makes its own key, and a
device that already reads the vault lets the new one in.

1. On the new device: `git-remote-sealed keygen -o ~/.config/sealed-key.txt > new.pub`.
   Move `new.pub` (the public half) to a device that already reads the vault.
2. There: `git-remote-sealed enroll new.pub`
3. On the new device: set `sealed.identity`, then `git clone sealed::...`.

A vault still on classic keys takes only classic keys, so `enroll`
refuses `new.pub`. Move the vault to post-quantum keys instead, and
name `new.pub` in the `rekey` (see below).

`enroll` rewrites the vault so the new key can read the whole history.
Every other device picks up the new key list on its next fetch.

To remove a key: `git-remote-sealed revoke <fingerprint>` (`info`
lists them). Removal is not erasure. The host may still keep older
copies that the removed key can read.

## Commands

- `git-remote-sealed info` — this device's key, what it remembers about the vault, and the vault's version and keys.
- `git-remote-sealed keygen [-o <file>]` — add a post-quantum key to your identity file and print its public half. Run it again to print the same key.
- `git-remote-sealed enroll <key-or-file>` — add a key.
- `git-remote-sealed revoke <key-or-fingerprint>` — remove a key (`--yes` to remove this device's own key).
- `git-remote-sealed rekey <key-or-file>...` — replace the whole key list (see below). It only shows the plan; `--apply` does it.
- `git-remote-sealed compact` — rewrite the vault as one snapshot. Deleted history really leaves the host here. `--repair` also fixes a vault whose recorded keys do not match what it is encrypted to.
- `git-remote-sealed forget --yes` — forget what this repository knows about a vault you re-created on purpose. Read its warning first.

A key argument can be a key, a file of keys (one per line, `#` comments),
or `-` for stdin.

Each command works on the repository's `sealed::` remote. If there are
several, name one: as the last argument, or with `--remote <name>` for
`rekey` (its other arguments are all keys).

## Moving a vault to post-quantum keys

Vaults made before 0.4.0 use classic X25519 keys. A future quantum
computer could break those, and someone who keeps a copy of your vault
today could read it then. To move a vault:

1. Update every device to 0.4.0 or later.
2. On each device: `git-remote-sealed keygen > <device>.pub`. This adds
   a post-quantum key next to the classic one. For the recovery key:
   `git-remote-sealed keygen -o recovery-key.txt > recovery.pub`.
3. Collect the `.pub` files on one device, and check the plan:
   `git-remote-sealed rekey *.pub`
4. If it lists every device and the recovery key: `git-remote-sealed rekey --apply *.pub`

This device's own key is added for you. A device or key not in the list
can no longer read the vault, so check the plan. The vault is now
format version 3; 0.3.x cannot read it. There is no way back: a
classic-only vault is a new vault, pushed with an identity file that
holds only the classic key.

Once every vault you use is version 3, delete the classic key line from
your identity file. `info` reminds you. Until then, a device that has
not read the vault at version 3 yet (a fresh clone, a newly added remote
URL, or a device that has not fetched since the move) could be fooled by
someone who breaks the classic key.

A vault made by 0.4.0 starts post-quantum if your identity file has a
post-quantum key, and warns if it does not.

## Vaults made with 0.2.x

Vaults made with 0.2.x do not record their keys. Reads work, but writes
are refused until you name every key the vault should have, once, from
any device that can read it:

```shell
git-remote-sealed rekey other-device.pub recovery.pub   # shows the plan
git-remote-sealed rekey --apply other-device.pub recovery.pub
```

The plan says how many keys the vault is encrypted to now. Post-quantum
keys here move the vault to version 3 in the same step. The old
`sealed.recipients` setting is no longer read; delete it. See
[CHANGELOG.md](CHANGELOG.md).

## Platforms

Linux and macOS only for now.

Prebuilt binaries cover Linux (x86_64, aarch64) and Apple Silicon. On an
Intel Mac, build from source with `cargo install` below.

## Installation

You need `git` on PATH.

Download a build from the [releases page](https://github.com/hibariya/git-remote-sealed/releases), check it, and put it on your PATH:

```shell
# proves the archive was built by this repo's release workflow, from a
# known commit — a checksum only says it matches a list published beside it
gh attestation verify git-remote-sealed-<target>.tar.gz --repo hibariya/git-remote-sealed

shasum -a 256 -c SHA256SUMS --ignore-missing
tar xzf git-remote-sealed-<target>.tar.gz
install -m 0755 git-remote-sealed-<target>/git-remote-sealed ~/.local/bin/
```

The Linux builds are static, so they do not care how old the distribution is.

Or build it yourself:

```shell
cargo install --git https://github.com/hibariya/git-remote-sealed
```

## Recovery without this tool

The encrypted files are ordinary git bundles. With `git`, `age`, and
your secret key, you can get the history back without this helper:

```shell
age -d -i key.txt 1-full.bundle.age > full.bundle
git clone --bare full.bundle recovered.git
```

A post-quantum vault needs `age` 1.3.0 or later. The full recovery steps
are in [docs/FORMAT.md](docs/FORMAT.md), Appendix A.

## The format and protocol

Start with [How a sealed vault works](docs/OVERVIEW.md) for a short explanation
of the files, push, fetch, and compaction.

[docs/FORMAT.md](docs/FORMAT.md) specifies the on-remote format completely enough to build another implementation from, with no reference to this code. It carries its own threat model (§1, §10) and a disaster-recovery appendix.

For the protocol core (sequence allocation, the trust-on-first-use pin, compaction) the machine-checked Quint model in [spec/](spec/) is normative: where the prose and the model disagree, the model wins. See [spec/README.md](spec/README.md) for what is proved, at what bounds, and what is deliberately left to simulation.

[Design notes](docs/DESIGN-NOTES.md) explain why the individual rules exist.

## Contributing

This implementation is written **from the spec alone**. If you port a fix from another implementation, say so in the pull request — where two implementations disagree, that is either a spec bug or an implementation bug, and quietly copying one into the other turns it into shared folklore instead.

Run the tests the way CI does, without a host toolchain:

```shell
podman compose run --rm check      # fmt, clippy, and the tests
```

Running the tests on the host needs `git` and `age` 1.3.0 or later
(`ci/install-age.sh` installs the pinned release the container and CI
use). One test also needs `quint` on the host, so the command above skips
it: the model-based test of the pin layer (see
[spec/README.md](spec/README.md)).

```shell
cargo test --locked --test mbt_pins -- --ignored
```

To verify the Quint specs, run:

```shell
podman compose run --rm spec # fast lane
podman compose run --rm spec-full # absence proofs (40min .. hours)
```

## Future works

- Support more platforms

## License

[MIT](LICENSE)
