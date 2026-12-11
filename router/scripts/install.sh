#!/usr/bin/env bash
# Run only after the owner approves installation.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
[[ $EUID -eq 0 ]] || { printf 'Run as root.\n' >&2; exit 1; }
[[ -r /etc/os-release ]] || exit 1
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || { printf 'This installer targets Ubuntu 24.04.\n' >&2; exit 1; }
if [[ -e /etc/frr/frr.conf ]] && ! grep -q '^! Managed by Natdeck' /etc/frr/frr.conf; then
  printf 'Existing FRR configuration is not owned by Natdeck. Stop and migrate it explicitly.\n' >&2
  exit 1
fi
stamp=$(date -u +%Y%m%dT%H%M%SZ)
backup="/var/backups/natdeck/$stamp"
install -d -m 0700 "$backup"
for path in /etc/frr /etc/natdeck /var/lib/natdeck /etc/systemd/system/natdeck.service /etc/systemd/system/natdeck.service.d /etc/systemd/system/natdeck-restore.service /etc/systemd/system/natdeck-guard.service /etc/systemd/system/frr.service.d /etc/systemd/system/systemd-networkd.service.d /usr/local/sbin/natdeck; do
  if [[ -e "$path" ]]; then cp -a --parents -- "$path" "$backup/"; fi
done
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends golang-go nodejs npm frr frr-pythontools nftables iproute2
bash scripts/build.sh
bash tests/kernel-engine.sh
bash tests/nat-smoke.sh
systemctl stop natdeck.service 2>/dev/null || true
install -d -m 0700 /etc/natdeck /var/lib/natdeck
install -m 0755 build/natdeck /usr/local/sbin/natdeck
if [[ ! -f /var/lib/natdeck/config.json ]]; then install -m 0600 config.example.json /var/lib/natdeck/config.json; fi
if [[ ! -f /etc/natdeck/environment ]]; then
  umask 077
  token=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
  printf 'NATDECK_TOKEN=%s\n' "$token" > /etc/natdeck/environment
  unset token
fi
if [[ ! -f /etc/frr/frr.conf ]] || ! grep -q '^! Managed by Natdeck' /etc/frr/frr.conf; then
  printf '! Managed by Natdeck\nfrr defaults traditional\nhostname natdeck\nservice integrated-vtysh-config\nno ip forwarding\nno ipv6 forwarding\n' > /etc/frr/frr.conf
  chown frr:frr /etc/frr/frr.conf
  chmod 0640 /etc/frr/frr.conf
fi
sed -i 's/^bgpd=.*/bgpd=yes/' /etc/frr/daemons
install -m 0644 deploy/natdeck.service /etc/systemd/system/natdeck.service
install -m 0644 deploy/natdeck-restore.service /etc/systemd/system/natdeck-restore.service
install -m 0644 deploy/natdeck-guard.service /etc/systemd/system/natdeck-guard.service
install -d /etc/systemd/system/frr.service.d /etc/systemd/system/systemd-networkd.service.d
install -m 0644 deploy/guard-required.conf /etc/systemd/system/frr.service.d/natdeck-guard.conf
install -m 0644 deploy/guard-required.conf /etc/systemd/system/systemd-networkd.service.d/natdeck-guard.conf
systemctl daemon-reload
systemctl enable --now natdeck-guard.service
systemctl enable --now frr
systemctl reload frr
systemctl enable --now natdeck-restore.service
systemctl enable --now natdeck.service
systemctl restart natdeck.service
systemctl --no-pager --full status natdeck.service
printf '\nInstallation finished. Backup: %s\n' "$backup"
printf 'Dashboard: http://127.0.0.1:9080 through an SSH tunnel.\n'
printf 'Read the access token as root from /etc/natdeck/environment.\n'
printf 'NAT is initially disabled. No LAN subnet or BGP neighbor has been chosen.\n'
