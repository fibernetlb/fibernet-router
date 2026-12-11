# FIBER net lb Router

Ubuntu 24.04 amd64 kernel routing, nftables NAT/firewall, FRR BGP and traffic shaping, controlled through the FIBER net lb dashboard. Release and update source: https://github.com/fibernetlb/fibernet-router.

## Install on a new machine

1. Verify the ISO SHA256 against its release metadata. If downloading split assets, run `python3 tools/join_iso.py --help` and assemble the original ISO before writing USB media.
2. Boot the ISO in BIOS or UEFI mode. Select **Install FIBER net lb Router**.
3. Choose the target disk, management network and Linux administrator account in Ubuntu's installer. Disk installation erases the disk you explicitly select. Existing server settings are not embedded in the image.
4. Reboot, remove the installation media and sign in at the console. Run `sudo fibernet-setup` to choose a management IPv4 address and a new dashboard password.
5. Open `https://<management-address>:9443`. The initial certificate is self-signed. Configure client/provider interfaces, routing, NAT, BGP and QoS for this machine.

The image contains its router package and runtime dependencies for offline installation. The underlying Ubuntu installer may use Internet access when available. There is no default dashboard password, provider address or customer configuration. DPI, WireOS, VPP and DPDK are not installed. This edition uses Linux kernel forwarding.

## Optional configuration restore

On a router with these maintenance tools installed:

```sh
sudo fibernet-config backup --output router.fnbak
```

Choose a separate backup passphrase. The authenticated encrypted backup contains router settings, which may include BGP passwords and Netwatch scripts. Keep it private. It excludes Linux accounts, SSH keys, dashboard credentials, TLS keys and traffic history.

Copy the backup to the new router after first-boot setup:

```sh
sudo fibernet-config restore-stage --file router.fnbak --map oldNic=newNic
sudo fibernet-config restore-apply STAGE_ID
# Test management access and client/provider connectivity before the Keep deadline.
sudo fibernet-config restore-keep
```

Staging does not activate settings. The new machine's management address and host default route are retained. Physical interface mappings require review; VLAN system names are retained. Restored Netwatch monitors are disabled until reviewed. Network activation uses the dashboard's existing Apply/Keep rollback window. Auxiliary settings are restored only on Keep.

## Updates & Backup dashboard

The Updates & Backup sidebar page provides signed release checks, confirmed application installation/rollback, encrypted backup download, and staged configuration restore with interface mapping and Apply/Keep. Jobs run in a root-only local helper so they survive a dashboard restart. Passphrases are not saved in job history. Temporary encrypted downloads expire after one hour.

Version 1.0.1 requires maintenance format 2 and the local helper. Existing version 1.0.0 routers must first install the signed dashboard maintenance bundle using its release instructions. The older updater rejects this application release until that support is installed. This one-time migration adds the helper and update module; future compatible binary updates remain manual. Do not install the complete fresh-router Debian package over a running router.

## Manual signed application updates

```sh
sudo fibernet-update status
sudo fibernet-update check
sudo fibernet-update install --tag v1.0.1
sudo fibernet-update rollback
```

Updates come from published stable releases in `fibernetlb/fibernet-router`. The embedded Ed25519 public key verifies a signed manifest; SHA256 and size checks verify the executable. GitHub access alone cannot authorize an unsigned executable. Updates require explicit confirmation; nothing installs automatically.

The updater backs up the previous executable, rejects pending network changes and incompatible rendered network plans, preserves Netwatch states, restarts the dashboard and checks settings, routing rules, NAT/QoS structures and network-service identities. Failed health checks restore the old executable. It does not reset connection tracking or restart networking/FRR. This first updater handles compatible application binaries only; OS, package dependencies and schema migrations need a separately reviewed maintenance release.

Ubuntu unattended-update timers are disabled in this installer, matching the requested manual maintenance policy. Review OS security updates manually. Existing routers do not gain these tools merely by creating this ISO; installation on an existing router requires a separate approved maintenance step.

## Configuration locations

| Item | Location |
| --- | --- |
| Router IP addresses, VLANs, routes, NAT, firewall and BGP settings | `/var/lib/natdeck/config.json` |
| Management address for operating-system boot | `/etc/netplan/99-fibernet-management.yaml` |
| Generated FRR BGP configuration | `/etc/frr/frr.conf` |
| Dashboard credentials and certificate | `/etc/natdeck/environment`, `/etc/natdeck/tls/` |
| Other dashboard settings and history | `/var/lib/natdeck/` |
| GitHub update source | `/etc/fibernet-router/update.json` |
| Update verification public key | `/usr/share/fibernet-router/release-public.pem` |
| Maintenance metadata and staged restores | `/var/lib/fibernet-router/` |

Use the dashboard for network changes rather than editing generated files. Do not copy another running router's provider/management addresses onto a live network without planning the cutover.

## Build and release

Source is under `router/`; maintenance tooling is under `tools/`. `router/scripts/install.sh` is a historical development script and is not the ISO installation path. The ISO uses `installer/install.sh`.

Build the frontend using the locked npm dependency file, then compile the Go executable. Build a Debian release using `tools/build_release.py`. Sign `manifest.json` with the release signing key; keep the private key outside this repository. `tools/build_iso.py` remasters the checksum-verified Ubuntu 24.04.5 image while replaying BIOS/UEFI boot metadata. `tools/split_iso.py` creates assets below GitHub's 2 GiB per-asset limit; `tools/join_iso.py` verifies and reassembles them.

The initial release public key is in `keys/release-public.pem`. Store the matching private key in an offline signing location or restricted release secret. Never commit credentials, configuration backups or signing private keys. A workflow can test/build candidate binaries; publishing a trusted update additionally requires the signed manifest and release assets.

On an Ubuntu 24.04 amd64 build machine with xorriso, dpkg-deb, OpenSSL, Go and Node available:

```sh
sudo python3 tools/fetch_runtime.py --output outputs/runtime
# Build router/static/app.js with npm ci && npm run build inside router/.
# Compile the router Go executable to outputs/natdeck.
python3 tools/build_release.py --binary outputs/natdeck --output outputs/release --version 1.0.0 --key /private/path/release-signing-key.pem
python3 tools/build_iso.py --base /path/ubuntu-24.04.5-live-server-amd64.iso --release outputs/release --runtime-debs outputs/runtime/debs --output outputs/fibernet-router-1.0.0-amd64.iso
```

Dependency fetching uses private APT indexes, an empty private package-status file and download-only mode. It does not install packages or change the build host's normal APT indexes. The explicit dependency set includes FRR's separate reload tools.

Tests: `python3 -m unittest discover -s tests -v`; application tests run from `router/` with `go test ./...`. Kernel packet tests require isolated network namespaces and root privileges. Build reports record the actual tests completed for a release.
