#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: sudo ./scripts/create-proxmox-lxc.sh --id ID --hostname NAME --storage STORAGE \
  --template STORAGE:vztmpl/debian-13-standard_*.tar.zst --bridge vmbrN --ip CIDR/GATEWAY \
  [--cores 4] [--memory 4096] [--disk 32] [--start]

Run this only on a Proxmox node. It creates a new unprivileged LXC and does
not expose any ports. Fetch the Debian 13 template with pveam first.
USAGE
}

id="" hostname="" storage="" template="" bridge="" ip="" cores=4 memory=4096 disk=32 start=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --id) id="$2"; shift 2 ;;
        --hostname) hostname="$2"; shift 2 ;;
        --storage) storage="$2"; shift 2 ;;
        --template) template="$2"; shift 2 ;;
        --bridge) bridge="$2"; shift 2 ;;
        --ip) ip="$2"; shift 2 ;;
        --cores) cores="$2"; shift 2 ;;
        --memory) memory="$2"; shift 2 ;;
        --disk) disk="$2"; shift 2 ;;
        --start) start=true; shift ;;
        --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

for value in id hostname storage template bridge ip; do
    [ -n "${!value}" ] || { usage >&2; exit 2; }
done
command -v pct >/dev/null || { printf '%s\n' 'This command requires a Proxmox node.' >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { printf '%s\n' 'Run this command as root.' >&2; exit 1; }
case "$id" in *[!0-9]*) printf '%s\n' 'ID must be numeric.' >&2; exit 2;; esac
pct status "$id" >/dev/null 2>&1 && { printf 'CT %s already exists.\n' "$id" >&2; exit 1; }
pvesm status --storage "$storage" >/dev/null
pveam list "${template%%:*}" | awk '{print $1}' | grep -Fx "$template" >/dev/null || {
    printf 'Template not found: %s\n' "$template" >&2; exit 1
}

pct create "$id" "$template" \
    --hostname "$hostname" --unprivileged 1 --ostype debian \
    --cores "$cores" --memory "$memory" --swap 512 \
    --rootfs "${storage}:${disk}" --net0 "name=eth0,bridge=${bridge},ip=${ip},firewall=1" \
    --features nesting=1 --onboot 0 --start 0
if [ "$start" = true ]; then pct start "$id"; fi
printf 'Created CT %s (%s). Install Kova inside it after updating Debian.\n' "$id" "$hostname"
