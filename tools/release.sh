#!/bin/sh
# Builds what a release consists of into target/dist: programs, checksums, dependencies.
set -eu
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || { echo "There are uncommitted changes."; exit 1; }
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
name="waysafe-$version-$(rustc -vV | sed -n 's/^host: //p')"
dist="target/dist/$name"
cargo build --release --locked -p waysafe-cli -p waysafe-bench
rm -rf "$dist"; mkdir -p "$dist"
cp target/release/waysafe target/release/waysafe-bench LICENSE NOTICE README.md "$dist"
{ echo "commit $(git rev-parse HEAD)"; rustc --version; } > "$dist/BUILD"
cargo tree --locked --workspace -e normal --prefix none --format '{p} {l}' | sed 's/ (\/[^)]*)//; s/ (\*)$//' | sort -u > "$dist/DEPENDENCIES"
tar -C target/dist -czf "$dist.tar.gz" "$name"
(cd target/dist && sha256sum "$name.tar.gz" "$name"/* > "$name.sha256")
echo "$dist.tar.gz"
