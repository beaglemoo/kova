#!/usr/bin/env sh
set -eu

repository="beaglemoo/kova"
version="${KOVA_VERSION:-latest}"
prefix="${KOVA_PREFIX:-/usr}"
config_dir="${KOVA_CONFIG_DIR:-/etc/kova}"
data_dir="${KOVA_DATA_DIR:-/var/lib/kova}"

usage() {
    printf '%s\n' "Usage: sudo ./scripts/install.sh [--version VERSION] [--repository OWNER/REPO]"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) version="$2"; shift 2 ;;
        --repository) repository="$2"; shift 2 ;;
        --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { printf '%s\n' 'Run this installer as root.' >&2; exit 1; }
command -v curl >/dev/null || { apt-get update; apt-get install -y --no-install-recommends ca-certificates curl; }
command -v sha256sum >/dev/null || { printf '%s\n' 'sha256sum is required.' >&2; exit 1; }
command -v systemctl >/dev/null || { printf '%s\n' 'systemd is required.' >&2; exit 1; }

case "$(uname -m)" in
    x86_64) architecture=amd64 ;;
    aarch64|arm64) architecture=arm64 ;;
    *) printf 'Unsupported architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac

case "$version" in
    latest)
        release_url="https://api.github.com/repos/${repository}/releases/latest"
        version="$(curl --fail --silent --show-error -L "$release_url" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)"
        ;;
esac
[ -n "$version" ] || { printf '%s\n' 'Could not resolve a release version.' >&2; exit 1; }

artifact="kova_${version#v}_linux_${architecture}.tar.gz"
base_url="https://github.com/${repository}/releases/download/${version}"
temporary_dir="$(mktemp -d)"
cleanup() { rm -rf "$temporary_dir"; }
trap cleanup EXIT INT TERM

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    "$base_url/SHA256SUMS" -o "$temporary_dir/SHA256SUMS"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    "$base_url/$artifact" -o "$temporary_dir/$artifact"
(cd "$temporary_dir" && grep "  $artifact\$" SHA256SUMS | sha256sum -c -)

install -d -m 0755 "${prefix}/bin" "$config_dir"
install -d -m 0700 "$data_dir" /var/log/kova
tar -xzf "$temporary_dir/$artifact" -C "$temporary_dir"
release_dir="$temporary_dir/kova_${version#v}_linux_${architecture}"
[ -d "$release_dir" ] || { printf '%s\n' 'Release archive layout is invalid.' >&2; exit 1; }
install -m 0755 "$release_dir/kova" "${prefix}/bin/kova.new"
mv -f "${prefix}/bin/kova.new" "${prefix}/bin/kova"
install -m 0644 "$release_dir/Caddyfile.example" "$config_dir/Caddyfile.example"
if [ ! -f "$config_dir/Caddyfile" ]; then
    install -m 0640 "$release_dir/Caddyfile.example" "$config_dir/Caddyfile"
fi
install -m 0644 "$release_dir/kova.service" /etc/systemd/system/kova.service
install -m 0644 "$release_dir/kova.tmpfiles" /usr/lib/tmpfiles.d/kova.conf
install -m 0644 "$release_dir/kova.sysusers" /usr/lib/sysusers.d/kova.conf
systemd-sysusers
systemd-tmpfiles --create /usr/lib/tmpfiles.d/kova.conf

if [ ! -f "$config_dir/kova.env" ]; then
    token="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    umask 077
    printf 'KOVA_TOKEN=%s\n' "$token" > "$config_dir/kova.env"
    chown root:kova "$config_dir/kova.env"
    chmod 0640 "$config_dir/kova.env"
fi
chown kova:kova "$data_dir" /var/log/kova
chown root:kova "$config_dir/Caddyfile"
chmod 0640 "$config_dir/Caddyfile"
systemctl daemon-reload
token="$(sed -n 's/^KOVA_TOKEN=//p' "$config_dir/kova.env")"
case "$token" in
    *[!A-Za-z0-9_-]*|'') printf '%s\n' 'KOVA_TOKEN has unsupported characters.' >&2; exit 1 ;;
esac
[ "${#token}" -ge 24 ] || { printf '%s\n' 'KOVA_TOKEN must be at least 24 characters.' >&2; exit 1; }
env KOVA_TOKEN="$token" "${prefix}/bin/kova" validate --config "$config_dir/Caddyfile" --adapter caddyfile
printf '%s\n' "Installed Kova ${version}. Edit ${config_dir}/Caddyfile, then run: systemctl enable --now kova"
