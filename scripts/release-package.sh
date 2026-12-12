#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: release-package.sh VERSION OS ARCH BINARY OUTPUT_DIR}"
os="${2:?usage: release-package.sh VERSION OS ARCH BINARY OUTPUT_DIR}"
arch="${3:?usage: release-package.sh VERSION OS ARCH BINARY OUTPUT_DIR}"
binary="${4:?usage: release-package.sh VERSION OS ARCH BINARY OUTPUT_DIR}"
output_dir="${5:?usage: release-package.sh VERSION OS ARCH BINARY OUTPUT_DIR}"
root_dir="$(cd "$(dirname "$0")/.." && pwd)"
stage_dir="$(mktemp -d)"
cleanup() { rm -rf "$stage_dir"; }
trap cleanup EXIT

package_name="kova_${version#v}_${os}_${arch}"
mkdir -p "$stage_dir/$package_name" "$output_dir"
install -m 0755 "$binary" "$stage_dir/$package_name/kova"
install -m 0644 "$root_dir/LICENSE" "$stage_dir/$package_name/LICENSE"
install -m 0644 "$root_dir/README.md" "$stage_dir/$package_name/README.md"
install -m 0644 "$root_dir/packaging/Caddyfile.example" "$stage_dir/$package_name/Caddyfile.example"
install -m 0644 "$root_dir/packaging/systemd/kova.service" "$stage_dir/$package_name/kova.service"
install -m 0644 "$root_dir/packaging/systemd/kova.tmpfiles" "$stage_dir/$package_name/kova.tmpfiles"
install -m 0644 "$root_dir/packaging/systemd/kova.sysusers" "$stage_dir/$package_name/kova.sysusers"
CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" python3 "$root_dir/scripts/notices.py" > "$stage_dir/$package_name/THIRD_PARTY_NOTICES.txt"
cp -R "$root_dir/docs" "$stage_dir/$package_name/"
tar -C "$stage_dir" -czf "$output_dir/$package_name.tar.gz" "$package_name"
