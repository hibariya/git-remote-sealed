#!/bin/sh
# Install the stock `age` CLI that tests/claims_e2e.rs runs FORMAT.md's
# Appendix A with. Distribution packages are too old for version 3 vaults
# (Debian and Ubuntu ship 1.1.x; post-quantum files need 1.3.0 or later),
# so this fetches a pinned upstream release and checks it against the
# SHA-256 listed on its GitHub release page.
#
#   ci/install-age.sh [bindir]     # default /usr/local/bin
set -eu

version=v1.4.0
case "$(uname -m)" in
x86_64 | amd64)
    arch=linux-amd64
    sum=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd
    ;;
aarch64 | arm64)
    arch=linux-arm64
    sum=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436
    ;;
*)
    echo "install-age.sh: no pinned age build for $(uname -m)" >&2
    exit 1
    ;;
esac

bindir=${1:-/usr/local/bin}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
file=age-$version-$arch.tar.gz
curl -fsSL -o "$tmp/$file" "https://github.com/FiloSottile/age/releases/download/$version/$file"
echo "$sum  $tmp/$file" | sha256sum -c -
tar -xzf "$tmp/$file" -C "$tmp"
install -m 0755 "$tmp/age/age" "$bindir/age"
"$bindir/age" --version
