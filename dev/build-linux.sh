#!/bin/sh
set -eu

if [ "$(uname -s)" != Linux ] || [ "$#" -gt 1 ]; then
    printf '%s\n' 'Usage on Linux: sh dev/build-linux.sh [output-directory]' >&2
    exit 2
fi

repo=$(CDPATH= cd -P -- "$(dirname -- "$0")/.." && pwd)
output="${1:-$repo/dist/linux}"
mkdir -p -- "$output"
output=$(CDPATH= cd -P -- "$output" && pwd)
cd "$repo"

target=$(rustc -vV | sed -n 's/^host: //p')
case "$target" in
    x86_64-unknown-linux-gnu) arch=x86_64 ;;
    aarch64-unknown-linux-gnu) arch=aarch64 ;;
    *) printf 'Unsupported Linux build target: %s\n' "$target" >&2; exit 1 ;;
esac
sysroot=$(rustc --print sysroot)
if [ ! -r "$sysroot/share/doc/rust/COPYRIGHT-library.html" ]; then
    printf '%s\n' 'The rust-docs toolchain component supplies the Rust library notices.' >&2
    exit 1
fi

build="${CARGO_TARGET_DIR:-$repo/dist/linux-target}"
stage=$(mktemp -d "$output/.zapret-rust.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

cargo build --locked --manifest-path native/Cargo.toml --target-dir "$build" \
    --target "$target" --release -p zapret-linux --bin zapret-rust-linux
binary="$build/$target/release/zapret-rust-linux"
version=$("$binary" --version | sed -n 's/^zapret-rust \([0-9][0-9.]*\)$/\1/p')
test -n "$version"

package="$stage/zapret-rust"
install -d -- "$package/licenses" "$package/lua"
install -m 755 -- "$binary" "$package/zapret-rust"
install -m 644 -- docs/linux.md "$package/README.md"
install -m 644 -- linux/lua/web.lua "$package/lua/web.lua"
install -m 644 -- licenses/LICENSE licenses/LICENSE-zapret2.txt licenses/LICENSE-tg-ws-proxy.txt "$package/licenses"
cargo metadata --locked --manifest-path native/Cargo.toml \
    --format-version 1 --filter-platform "$target" > "$stage/metadata.json"
cargo run --locked --manifest-path native/Cargo.toml --target-dir "$build" \
    -p zapret-core --example linux_notices -- "$stage/metadata.json" "$sysroot" \
    "$package/licenses/LICENSE-rust.txt"

name="zapret-rust-v$version-linux-$arch-engine-preview.2.tar.gz"
tar -C "$stage" -czf "$stage/$name" zapret-rust
(cd "$stage" && sha256sum "$name" > "$name.sha256")
# Publish prepared files without overwriting a previously built candidate.
ln -- "$stage/$name" "$output/$name"
if ! ln -- "$stage/$name.sha256" "$output/$name.sha256"; then
    rm -- "$output/$name"
    exit 1
fi
printf '%s\n' "$output/$name"
