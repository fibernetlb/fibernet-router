#!/bin/bash
# Executed inside the newly installed Ubuntu target, after disk confirmation.
set -euo pipefail
cd -- "$(dirname -- "$0")"
test "$(id -u)" = 0
. /etc/os-release
test "$ID" = ubuntu && test "$VERSION_ID" = 24.04
if test -e /var/lib/natdeck/config.json; then
  echo 'Router settings already exist; use signed update maintenance instead.' >&2
  exit 1
fi
sha256sum -c SHA256SUMS
openssl pkeyutl -verify -pubin -inkey release-public.pem -rawin -in manifest.json -sigfile manifest.sig
python3 - <<'PY'
import hashlib,json,pathlib
d=json.loads(pathlib.Path('manifest.json').read_text());p=d['package'];f=pathlib.Path('debs')/p['filename']
assert f.name==p['filename']and f.stat().st_size==p['size']and hashlib.sha256(f.read_bytes()).hexdigest()==p['sha256']
PY
# Use the ISO's local dependency repository; the router package is offline.
printf 'deb [trusted=yes] file:%s/debs ./\n' "$PWD" > /opt/fibernet-media/offline.list
apt-get -o Dir::Etc::sourcelist=/opt/fibernet-media/offline.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 update
DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends -o Dir::Etc::sourcelist=/opt/fibernet-media/offline.list -o Dir::Etc::sourceparts=- install fibernet-router
# Preserve the requested explicit maintenance policy. App updates are manual.
printf 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' > /etc/apt/apt.conf.d/99-fibernet-manual-updates
systemctl mask apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service
printf 'FIBER net lb router is ready. After reboot, run sudo fibernet-setup.\n'
