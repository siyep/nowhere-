[English](/README.md) | [简体中文](/README.zh_CN.md)

# Adam VPS Manager (v9.6)

[![CI — Build, Lint & Test](https://github.com/siyep/nowhere-/actions/workflows/ci.yml/badge.svg)](https://github.com/siyep/nowhere-/actions/workflows/ci.yml)
[![Release v9.6](https://img.shields.io/badge/release-v9.6-blue)](https://github.com/siyep/nowhere-/releases/tag/nowhereV9.6)

Adam is a static Go VPS manager for Linux with an interactive menu, CLI subcommands, and declarative `adam apply` profiles. It installs, hardens, and maintains **Nowhere v3.6.1 (NW3)**, **Snell v6**, **Xray (SS2022 / VLESS REALITY / XHTTP / dokodemo-door)**, **Realm**, and **Domain Reverse Proxy (Caddy / Cloudflare Tunnel)** — together with unified certificate/port/service registries, UFW / `firewalld`, Fail2ban, system & network tuning, encrypted backup/restore, alert notifications, multi-client config export, and two-stage self-healing maintenance.

The interactive UI and CLI support both **Simplified Chinese** and **English** (`adam lang zh` / `adam lang en`, `adam --lang en ...`, or `ADAM_LANG=en adam`).

### Uninstall Adam

Run `sudo adam uninstall-script` in a terminal or choose **11) Uninstall Adam**. Review the firewall and credential cleanup choices, choose whether to purge `/etc/nowhere`, and confirm. Adam stops and removes its managed services before removing its own commands and timers. Nowhere menu option 16 removes the Nowhere service and keeps Adam.

---

## Quick Start & Upgrade

### Install v9.6

Run this command in Bash as `root`. The installer automatically detects your architecture and verifies the bootstrap download against its pinned SHA-256 checksum.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh)
```

The bootstrap verifies the core's published SHA-256, native ELF header, and embedded release tag. It installs `adam-core` and the `adam`, `zt`, `pz`, `cxpz`, and `cq` entrypoints in `/usr/local/bin`. Run `sudo adam menu` to reopen the menu.

<details>
<summary>Manual download by architecture</summary>

Run the example in a fresh directory. Replace `amd64` with `arm64`, `386`, or `arm` for 64-bit ARM, 32-bit x86, or ARMv7, respectively. [Release v9.6](https://github.com/siyep/nowhere-/releases/tag/nowhereV9.6)

```sh
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fSLO https://github.com/siyep/nowhere-/releases/download/nowhereV9.6/adam-bootstrap-linux-amd64 && \
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fSLO https://github.com/siyep/nowhere-/releases/download/nowhereV9.6/adam-bootstrap-linux-amd64.sha256 && \
sha256sum -c adam-bootstrap-linux-amd64.sha256 && chmod +x adam-bootstrap-linux-amd64 && \
sudo ./adam-bootstrap-linux-amd64 --tag nowhereV9.6
```

</details>

### Build and install locally

```sh
go -C core run ./cmd/repotool build /tmp/adam-build
sudo /tmp/adam-build/adam-bootstrap-linux-amd64 --from-local /tmp/adam-build/adam-core-linux-amd64
sudo adam menu
```

### Upgrade from v8.9 / v9.0

On an existing v9.0 host, run `sudo adam update-script` to update `adam-core` in place (with automatic rollback backup). On an existing v8.9 host, run `sudo adam update-script`, then `sudo adam menu` — the transition script installs the verified v9.6 Go binary on first use and forwards the command to it. Existing service identities and configuration paths carry over. [ADR-001](docs/adr-single-binary-core.md)

The original v8.9 installer and checksum are available from the previous release. [Release v8.9](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.9)

Use `--non-interactive` or `adam apply <profile.env|--env> [--dry-run]` for automated provisioning.

---

## Requirements

| Item | Requirement |
| --- | --- |
| OS & Init | Debian 11+ / Ubuntu 20.04+ (`apt`), RHEL / Rocky / Alma / Fedora (`dnf`/`yum`, auto-EPEL), or Alpine (`apk`); supports `systemd`, OpenRC, and non-systemd containers (cron fallback) |
| Architecture | `adam-core` builds for `x86_64`, `arm64`, `i386`, and `armv7l`. Component availability depends on upstream releases. |
| Privileges | `root` (`--version`, `--help`, and `caps` work without `root`) |
| Network | HTTPS access to GitHub and `dl.nssurge.com` (for installation & auto-updates) |
| Optional | Cloudflare API Token (for DNS-01 certificates / Tunnel), read-only `GITHUB_TOKEN` (raises GitHub API limit from 60/hr to 5000/hr) |

The XanMod kernel is `x86_64` only and cannot be used in container-based virtualization such as LXC or OpenVZ.

---

## What's New in v9.6

- **Snell DNS stub fallback**: fresh installs whose first valid nameserver is a loopback stub (e.g. `127.0.0.53`) default Snell upstream DNS to `8.8.8.8, 1.1.1.1`; new ports inherit primary DNS, manual DNS is preserved across install/update/repair, and invalid upstreams (loopback/unspecified/multicast) are rejected.

## What's New in v9.5

**Outbound alerts.** Maintenance → 23 imports a local `0600` file into `/etc/adam/notify.json`. Example with a placeholder endpoint
```json
{"node_id":"edge","cooldown_hours":12,"channels":[{"kind":"webhook","url":"https://example.org/alerts"}]}
```
Use a node alias. Telegram needs `token` and `chat`, Bark needs an HTTPS push URL, and ntfy/webhook accept an HTTPS URL and optional bearer token. Keep credentials local. No listener is opened. Restart loops, certificate failures or expiry within 14 days, backup failures and audits use the same dispatcher. The cooldown is 6–24 hours (default 12). Recovery includes the suppressed count. Tests bypass cooldown. Protect `/var/lib/adam/notify-state.json` (0600).

```text
adam notify status --json
adam notify test --json
adam integrity init --json
adam integrity verify --notify --json
adam doctor --smoke --json
adam fleet audit --baseline /etc/adam/fleet-baseline.json --nodes edge,exit --notify --json
adam fleet upgrade --core realm --version v2.9.7 --canary --canary-node edge --dry-run --json
adam export render --all --out ./profiles-new --json
adam fleet relink --node exit --new-ip 203.0.113.10 --json
```

**Integrity and rollout.** Initialize only on a trusted machine. Maintenance → 24 captures SHA-256 digests and unit, cron and container allowlists in `/var/lib/adam/integrity.json`. Reinitializing accepts the current state. Verification is read-only. On each Snell target put the trusted extracted binary SHA-256 in `/etc/adam/snell.sha256` (0600). Daily maintenance checks an existing baseline and fleet inventory. An optional fleet baseline (0600) looks like `{"versions":{"realm":"v2.9.7"},"zram":true,"realm_udp_timeout":60}`. Preview first. Replace `--dry-run` with `--yes` to deploy, adding `--canary-only` to stop after the pilot. Each host must pass integrity, version and listener checks. Failure stops rollout. Exit codes are 1 runtime/SSH, 2 input/permissions, 10 drift, 11 integrity, 12 rollback verified and 13 rollback failed. For 13 check `alert_failed` and intervene immediately.

**Offline profiles and migration.** Choose a new directory. Use `--client surge|egern|mihomo|singbox` instead of `--all` for one file. A trusted local `--template` wraps `{{.Body}}` and may use `{{.Client}}` and `{{.Count}}`. Use `--override-addr host:port` locally or `--fragments DIR --inventory FILE` with private (0600) `DIR/<alias>/{surge,mihomo,singbox}.raw` from `adam export --format FORMAT --raw`. Egern uses Surge data. Only paths, counts and digests appear in JSON. The files contain credentials.

Inventory `Via` describes client chains. Declare physical Realm edges separately in `<inventory>.relays.json` (0600), for example `[{"from":"edge","to":"exit","rule":"001","target_host":"exit.example.org","target_port":443,"protocol":"xray","send_proxy":false}]`. Use the actual rule ID and current target. Never enable PROXY for Snell. Review the preview before adding `--apply --yes --re-export`. On restore with `--node` and `--new-ip`, confirm the relink or explicitly add `--relink` for automation. Verify SSH host keys first.

### Core versions and fleet management

**12) Core versions** manages Xray, Realm, Snell and Nowhere. Use `adam core set xray --tag v26.11.9`, `adam core list xray`, `adam core rollback xray --index 1` (or 2) and `adam core unlock xray`. Set up the Nowhere role first. For Snell supply `--sha256` with the trusted SHA-256 of the extracted executable. A pin suppresses automatic upgrades. Xray tests the current configuration using the candidate. The version manager smoke-tests the other cores in an isolated Linux network namespace, so an unavailable namespace blocks replacement. Snapshots in `/var/lib/adam/core-history` contain credentials, configuration and binaries, including Xray geo data. Protect this directory.

**Certificates.** With Cloudflare DNS-01, add `--wildcard example.org` to Portal installation or Xray TLS node creation for both example.org and *.example.org. Supply the actual host as the node domain. Reuse checks the SAN, key and at least 15 days of remaining validity across Certbot lineages. `adam status --json` and `adam doctor --json` expose `certificates[].days_left` without certificate paths or keys.

**13) Fleet management and backups** uses SSH public keys on port 60000 by default. Install Adam on each target and verify known_hosts first. No SSH agent, forwarding or new daemon is needed. Inventory defaults to `~/.config/adam/fleet.json` (0600). Use `--inventory` for another private file. The primary needs SSH and write access to the output directory.

```text
adam fleet add --node edge --host edge.example.org --identity /root/.ssh/id_ed25519
adam fleet add --node exit --host exit.example.org --identity /root/.ssh/id_ed25519 --via edge
adam fleet list
adam fleet status
adam fleet doctor
adam fleet upgrade --canary-only --yes
adam fleet upgrade --canary --yes
adam fleet export --out ./new-profiles
adam fleet backup --config /root/r2.json
adam fleet objects --node edge --config /root/r2.json
adam fleet download --object OBJECT --out ./new.tgz --config /root/r2.json
adam fleet restore --node exit --object OBJECT --new-ip 203.0.113.42 --config /root/r2.json --yes
adam fleet schedule --hour 3 --config /root/r2.json --yes
```

Use `edit` with the same fields as add, or `remove --node NAME`. Use `--canary-only` to stop after the first node for observation. With `--canary`, every upgrade captures its own baseline and checks doctor before continuing. Errors stop the rollout. Offline export writes four private profiles, including credentials. The first compatible relay entry supplies the hop for Surge, Mihomo and sing-box. Unsupported chains are omitted. Egern 2.22.0+ supports Shadowsocks and Snell v1–v6. For Snell v6, the exported `mode` must match the server (`default`, `unshaped` or `unsafe-raw`). Each `prev_hop` points to the first compatible Egern entry on the preceding relay. If a relay has no compatible entry, Adam skips dependent nodes and warns.

The 0600 R2 JSON file holds Account, Bucket, Prefix, Access, Secret, Passphrase (at least 16 bytes) and Keep (default 7 per node). Environment overrides are R2_ACCOUNT_ID, R2_BUCKET, R2_PREFIX, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, ADAM_BACKUP_PASSPHRASE and R2_KEEP. Use absolute paths and a self-contained file for root cron in /etc/cron.d (hour -1 removes the job). Keep a separate copy of the passphrase. The primary streams version 1 AES-256-GCM frames bound to the source name and object. Unversioned development archives are incompatible. Download decrypts to a new 0600 file. Restore replaces target settings. Local `adam restore FILE --new-ip IP` remaps public IPs and interface bindings and installs missing cores for the target architecture. Use `--non-interactive --yes` only after checking the destination.

Fleet archives are limited to 512 MiB before encryption. Repeated and leading/trailing slashes in R2 prefixes are normalized. For migration, supply a public address. Adam protects the SSH session and live listeners, and syncs firewalld rules in the destination interface’s zone. Verify SSH access on the new host before migration.

Backups contain configuration only. Existing native executables are retained. Missing cores use target-architecture packages with recorded versions where available (Xray uses its installer channel). Check old configuration compatibility before restoring. If the old build is unavailable, install a compatible native build first. Snell publishes no trusted SHA-256. Automatic provisioning uses the normal HTTPS, archive, architecture and version checks and records a local audit hash. For strict verification, preinstall with `adam core set snell --tag VERSION --sha256 HASH` using a trusted digest of the **target architecture’s extracted executable**. Never reuse a different architecture’s digest.

**Xray core options.** Update global settings with `adam xray options --json '{"loglevel":"warning","domainStrategy":"AsIs","udp":true,"fragment":false,"noise":false,"mux":0,"dns":{"servers":["1.1.1.1"],"queryStrategy":"UseIP","disableCache":false},"sockopt":{"tcpKeepAliveIdle":60,"tcpFastOpen":false}}'`. Mux requires a non-Vision VLESS outbound. Managed exit routing retains control of DNS. Sniffing applies to all nodes. Add `"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":true}` to the same JSON object. UDP controls default direct traffic only. Residential and CN blocking rules take priority. Omitted keys stay unchanged. Use false or zero to disable, null to remove one option, or `--reset` to clear all. Client links stay unchanged.

## What's New in v9.3

- **Snell v6 hardening**: latest-version discovery now re-probes from the release-notes result, covers `rc1` and cross-patch prereleases, accepts hyphenated tags, and distinguishes network failures from 404s, so the newest test/stable build is found reliably. ARMv7 now gets an explicit error (official v6 dropped `linux-armv7l`). Health checks compare versions via `version.txt` with a longer timeout.
- **Snell update safety**: new `SNELL_AUTO_UPDATE_POLICY` (`all` / `stable-only` / `notify-only`), beta-channel auto-update defaults off in the wizard, and newer-major / prerelease upgrades surface as alerts instead of applying silently. `unsafe-raw` now defaults to a loopback listen address; public binds require explicit opt-in.
- **Snell configuration**: custom DNS upstream (`dns`) and `egress-interface` (with systemd/OpenRC capability injection), `--listen-host`, legacy `obfs`/`ipv6` keys stripped on write, Surge export emits `mode=` only for v6+, reuse/TFO controls, extra ports editable in place, per-port logs with `SNELL_LOG_LEVEL`, deeper health checks, and an append-only download SHA-256 audit log.
  - On fresh installs, if the first valid nameserver in `/etc/resolv.conf` is a loopback stub (e.g. `127.0.0.53`), Snell defaults to `8.8.8.8, 1.1.1.1`. Otherwise it uses the system resolver. Override with `--dns-servers 9.9.9.9,1.1.1.1` or select system DNS with `-` or `none`. New ports inherit the primary DNS unless overridden. Existing settings and the system resolver file are preserved.
- **Nowhere upstream alignment**: upstream is still `v3.6.1`; share links now always carry explicit `net=tcp` (UDP already carried `net=udp`), matching the upstream share-URL clarification.

## What's New in v9.1

- **Nowhere `v3.6.1` Support & Protocol Alignment (`TARGET_NW_VERSION="v3.6.1"`)**:
  - Updated default Morph profile to `grade=core` + `cipher=aes` across Portal/Egress wizards, Egress URL parsing, and `adam apply`, matching upstream `v3.6.0+` defaults.
  - Service URLs (`portal://`, `vector://`, `egress://`, `nowhere fingerprint`), `nowhere://` share links, `anywhere://` deep links, and QR codes now always emit explicit `morph=1&grade=<grade>&cipher=<cipher>` (or `morph=0`) parameters so `v3.5.x`/`v3.6.x` peers and clients never silently diverge.
  - Added breaking-upgrade protection across the `v3.6.0` boundary (UDP Socket Extension wire format break and Morph default flip): automatic maintenance blocks silent upgrades from `< v3.6.0` to `>= v3.6.0`, interactive `update` / `select-version` prompt for peer confirmation, non-interactive upgrades require `--peers-upgraded`, and bilingual upgrade notes cover `v3.6.0` and `v3.6.1` (Direct UDP per-Flow LRU cache).
- **Nowhere Reliability & UX Fixes**:
  - Fixed empty Morph Prelude display in `config.txt` and `adam config` (`MORPH_TCP_PRELUDE_VALUE` / `MORPH_UDP_PRELUDE_VALUE`), init-aware common command hints (`systemd` / OpenRC / container), and `adam logs` messaging without systemd/OpenRC.
  - Fixed `backup` / `restore` archive validation to preserve `acme.sh` (`letsencrypt-dns`) certificates under `/etc/nowhere/certs/<domain>/*.pem`, and added an upfront `acme.sh` installation check with clear guidance in wizard and ACME flows.
  - Fixed `adam nowhere-repair` on Egress to preserve `EGRESS_HANDSHAKE_TIMEOUT` as `NOW_HANDSHAKE_TIMEOUT`, and made `tls=1` share-link rendering degrade gracefully when the runtime TLS pin is temporarily missing (still printing available links with a warning).
  - Fixed Egress URL parser and paste sanitizer to follow upstream "first recognized duplicate wins" semantics, fixed `adam doctor` false positives for `0640` `/etc/nowhere/.service.env` under OpenRC, added targeted root fallback for unprivileged bind failures, ensured daily maintenance always refreshes `tls=1` pin even without a notifier, and aligned `adam apply` (certificate reuse check, prelude/timeout/listen-host fields, and staging layout).

## What's New in v9.0

- The native Go manager now runs the bilingual menus, protocol installers, service maintenance, and `adam apply`.
- The release ships static `adam-core` and bootstrap binaries for Linux amd64, arm64, 386, and ARMv7. Each download has a SHA-256 checksum, and the release includes a `SHA256SUMS` manifest.
- v8.9 hosts can upgrade in place through the transition script. Go installations can use `adam update-script` for future updates and retain the previous binary for rollback.

## What's New in v8.9

The following describes the published v8.9 release.

- Nowhere's Portal wizard shows prompts while holding its maintenance lock and hides authenticated Vector SOCKS input. TLS=1 and TLS=2 connection reports include concrete Anywhere share and import links, plus enabled Vector and Egress links when their trust settings are available.
- Portal apply on systemd uses the same deployment path from Bash and adam-core. It validates the public address and TLS certificate, retains the existing shared key unless explicitly replaced, and reports activation failures. Install the Nowhere binary before applying. Use `adam install-egress` for a local Egress service.
- Binary installs and updates require an upstream SHA-256 digest. Nowhere stages service changes, switches certificate generations as a pair, and restores the previous deployment when activation fails.

## What's New in v8.8

[Release v8.8 (`nowhereV8.8`)](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.8) is merged directly into `main` (`SCRIPT_VERSION="8.8"`, `CoreVersion="8.8-core"`, `TARGET_NW_VERSION="v3.5.0"`) and brings **three core upgrade steps** plus the **Nowhere v3.5.0 module update**:

- **Step 1 — Security, TLS & Keepalive Hardening (`C1–C2`, `H1–H17`)**:
  - **Restore-Time Security (`C1`, `C2`)**: Pre-extract static & content validation (`_restore_validate_archive` via Python `tarfile` + strict Bash fallback) and `nowhere_env_safe` reject `.env` shell injection, unsafe Fail2ban directives (`action*`, `filter`, `logpath`), `renewal-hooks/*`, `cert-sync.sh`, `renewal/*.conf` hooks, and SUID/SGID/sticky bits; extraction enforces `--no-same-owner --no-same-permissions`; symlinks are restricted to canonical Let's Encrypt `live/*.pem -> ../../archive/*/*.pem` targets only (eliminating `//`, `/./`, `..`, and ` -> ` bypasses).
  - **TLS & ACME Reliability (`H1–H7`)**: Dual-stack IPv4/IPv6 DNS validation (removes IPv4-only `--http-01-address 0.0.0.0`), atomic verified cert sync (no `0600` downgrade fallback), `$RENEWED_LINEAGE`-scoped deploy hooks, `acme.sh` exit code `2` (not due) + `--ecc` + `--home` handling, source + runtime (`$CRT_RUNTIME`) expiry/drift checks, explicit `--cert-name`, hardened `migrate-tls2` with atomic rollback, port-80 renewal sentinel (`/run/nowhere-certbot-renewing`), `tls=1` pin refresh on restart, and `adam probe --local` SNI preservation.
  - **Keepalive, Locking, Self-Update & Module Hardening (`H8–H17`)**: Watchdog Stage-1 restart cap (3/30 min) & fail-closed `nowhere_healthy`, BusyBox `flock` + atomic `mkdir`+PID fallback locking, strict SHA-256 self-update (`MAINT_SCRIPT_STRICT_SHA=1`) with downgrade refusal & rollback, non-`source` `state_load` + env `GITHUB_TOKEN` preservation, non-systemd `/etc/cron.d/adam-maintain` fallback, global `--lang zh|en` / `--yes` / `--non-interactive` / non-root `--version`, `dangerous` confirmation guard & max-3 retry cap, Xray `IPIfNonMatch` SSRF defense, SSH lockout abort guard, ghost-Portal detection fix, and Snell / Xray / Realm / Xray-Fwd / Caddy / CF Tunnel / Tuning fixes.
- **Step 2 — Unified Certificate Registry, Service Lifecycle, Port Registry & `adam apply`**:
  - **Unified Cert Registry (`adam certs [list|check|sync]`)**: Single TCP-80 ACME lease coordinator (`cert_reg_acquire_port80` / `cert_reg_release_port80`), atomic verified cert sync (`cert_reg_sync_copy`), `$RENEWED_LINEAGE`-scoped deploy hooks, and cross-service expiry/drift monitoring.
  - **Unified Service Lifecycle & Multi-Distro Completeness (`adam caps`)**: Unified `debian` / `rhel` / `alpine` detection, `systemd` / `openrc` / `none` init abstraction, automatic RHEL/Rocky `epel-release` bootstrap, minimal systemd sandbox profiles + OpenRC script generator, and atomic binary upgrades with automatic rollback.
  - **Unified Port Registry (`adam ports [list|check|sync]`)**: Single TCP/UDP port truth table across SSH, Nowhere, Snell, Xray, Realm, and Caddy with conflict checks, UFW & `firewalld` synchronization (with SSH lockout guard), and `net.ipv4.ip_local_reserved_ports` persistence.
  - **Declarative / Headless `adam apply`**: Non-`source` answer-file / `--env` deployment engine supporting `--dry-run`, `--lang`, `--yes`, and `--non-interactive` across Nowhere (`tls=1` & `tls=2`), Snell, maintenance timers, and firewall sync.
- **Step 3 — Go Single-Binary Core (`adam-core`, `adam-bootstrap.sh`)**:
  - Zero-dependency Go 1.24 stdlib (`CGO_ENABLED=0`) static stripped ELF binaries for `linux/amd64` and `linux/arm64` (`adam-core 8.8-core`) implementing native C1/C2 tar validation, OpenSSL-interoperable AES-256-CBC PBKDF2-HMAC-SHA256 (600,000-iter) archive encryption (`backup --encrypt --in/--out`) & `restore`, native `crypto/x509` Nowhere cert inspection/sync, `caps`, `ports [list|check]`, declarative `apply` (accepting `KEY=VAL` and `KEY="VAL"` profiles), `doctor [--json]`, and transparent delegation to `/usr/local/bin/adam-nowhere-manager.sh` for interactive `menu` / bare `adam`, shortcuts (`zt`/`pz`/`cxpz`/`cq`), `ports sync`, full `backup`, `migrate-tls2`, ACME cert flows, and protocol wizards (see [ADR-001](docs/adr-single-binary-core.md)).
- **Nowhere `v3.5.0` Module Update (`TARGET_NW_VERSION="v3.5.0"`)**:
  - Added Morph `grade` (`full` default / `core`) and `cipher` (`chacha` default / `aes`) across Portal & Egress wizards, saved config/draft files, `nowhere_env_safe`, independent sanitization, Portal / Vector / Egress / Anywhere share-link / Probe URL builders, `nowhere fingerprint` calls (with `NOW_MORPH_TCP_PRELUDE`), and declarative `adam apply` (`APPLY_NOWHERE_MORPH_GRADE`, `APPLY_NOWHERE_MORPH_CIPHER`).
  - Defaults remain `grade=full` + `cipher=chacha` (omitted from default URLs), keeping existing URLs, keys, and certificates unchanged and ensuring legacy `v3.3.0` configs load cleanly.
  - Extended `print_upgrade_notes` with bilingual `v3.4.0` (`cipher=aes`, no negotiation/fallback, QUIC flow-control windows `4 MiB` stream / `16/16/32 MiB` conn / `8/16/32 MiB` send, Linux GNU non-AVX `SIGILL` fix) and `v3.5.0` (`grade=core`, matching `grade` & `cipher` on both peers) reminders.
- **Included from v8.7**:
  - Automatic `/usr/local/bin/adam` shortcut bootstrap on first interactive menu launch and across every component installer (Snell, Xray, Realm, Caddy, Cloudflare Tunnel, Nowhere).
  - Enhanced `adam probe [target] [--local]` with CLI arguments, non-TTY defaults, and automatic loopback (`127.0.0.1`) diagnosis when cloud NAT lacks hairpinning; journal-first TLS fingerprint lookup eliminating spurious `tls connection failed` log noise.
  - Container / `hidepid` resilient diagnostics: `adam doctor` falls back to managed-port matching when `ss -p` hides process names, formats concise versions, reports restricted `ufw` clearly, and distinguishes `unconfigured` vs `not-installed` in `--json`; `xray`/`snell` health checks downgrade read-only `ip_local_reserved_ports` cleanly.
  - Strict cipher validation in `xray_add_ss`, compact ML-DSA-65 `pqv` summary & QR length guard (`>1200` chars), tab-formatted Caddyfile (0 Caddy format warnings), bracketed `[::]:PORT` Xray forward display, aligned bilingual menu banner with script version, and interactive `adam watchdog` summary.
- **Included from v8.6**:
  - **CSPRNG Engine**: Cryptographic randomness across keys, ports, shortIds, paths, and Snell 32–48 char PSKs.
  - **Protocol Anti-Fingerprinting & Post-Quantum**: Xray REALITY multi-shortIds, CSPRNG `spiderX`, `maxTimeDiff: 60000`, ML-DSA-65 (`&pqv=`), RTT latency-ranked SNI selection, XHTTP `xPaddingBytes`, ECDSA P-256 self-signed certs, and `adam xray edit` hot-rotation; Nowhere `HANDSHAKE_TIMEOUT=auto`.
  - **Supply-Chain & Runtime Security**: `secure_curl` (HTTPS TLS ≥ 1.2), official SHA-256/SHA-512 + native ELF verification (minified GitHub JSON & `mawk` compatible), systemd 8-directive sandbox hardening, `.sha256`-verified self-update, and AES-256-CBC (PBKDF2 600k) encrypted backups.
  - **Observability & Self-Healing**: Two-stage Watchdog self-healing (30-min cooldown), `adam notify` (Telegram/Bark/Webhook), NTP sync check, `adam doctor --json`, and `adam export mihomo|singbox|surge`.

---

## Main Menu

```
── Protocols ──
1) Nowhere     Portal / Egress: install, configure, connection info, certificates, versions, repair
2) Snell v6    Install, multiple ports, follow official betas, health check, repair
3) Xray        SS2022 / VLESS: REALITY Vision, XHTTP REALITY/TLS/CDN, VLESS Encryption, hot-edit, dokodemo-door
── System & Forwarding ──
4) Script      Update this script (SHA-256 verified) / reinstall shortcuts
5) Firewall    ufw / firewalld: install, allow and remove ports, sync managed ports, enable / disable
6) Fail2ban    SSH brute-force protection: ban time, banned IPs, enable / disable
7) Tuning      TCP tuning (tcpfit) / Memory optimization / XanMod kernel / DNS / IPv4·IPv6 priority / disable IPv6 / SSH key login
8) Maintenance Two-stage watchdog / auto-updates / encrypted backup & restore / doctor / repair-all / notify / export
9) Realm       TCP/UDP/WS/WSS port forwarding, batch rules, TOML validation, export/import, repair
10) Proxy      Domain reverse proxy (Caddy auto-HTTPS multi-site & Cloudflare Tunnel)
11) Uninstall Adam
```

---

## Command-line Usage

```bash
adam                                       # open the main menu
adam --version                             # show the Adam version (non-root OK)
adam [--lang zh|en] [--yes] help           # list every subcommand
```

| Area | Examples |
| --- | --- |
| Nowhere | `adam nowhere` · `adam install` · `adam config` · `adam status` · `adam update` · `adam rollback` · `adam probe [--local]` · `adam migrate-tls2` · `adam nowhere-repair` |
| Snell | `adam snell` · `adam snell install` · `adam snell add-port` · `adam snell del-port 30002` · `adam snell health` · `adam snell repair` |
| Xray | `adam xray` · `adam xray add` · `adam xray edit [tag]` · `adam xray links` · `adam xray health` · `adam xray repair` · `adam xray fwd` |
| Realm & Proxy | `adam realm` · `adam proxy` · `adam caddy` · `adam tunnel` |
| Unified Subsystems | `adam certs [list\|check\|sync\|renew\|issue]` · `adam ports [list\|check\|sync]` · `adam caps [--json]` · `adam apply <profile.env\|--env> [--dry-run]` |
| Firewall & Fail2ban | `adam fw allow 443/tcp,8000-8100` · `adam fw sync` · `adam f2b bantime 1h` · `adam f2b banned` |
| Tuning | `adam tune tcp` · `adam tune xanmod` · `adam tune dns set` · `adam tune prefer ipv4` · `adam tune ipv6 off` |
| Ops & Maintenance | `adam repair` · `adam doctor [--json]` · `adam notify` · `adam export mihomo\|singbox\|surge` · `adam backup [--encrypt]` · `adam restore <file>` · `adam update-script` · `adam lang [zh\|en]` |

**Nowhere shortcuts**: `zt` (status) · `pz` (config) · `cxpz` (reconfigure) · `cq` (restart)

### Installing and migrating Xray nodes

For one VLESS or SS2022 client, use the Xray import menu or pass a JSON source to `add`, `edit` or `import`. Existing nodes stay unchanged until edited. Use a private file (0600), stdin (`-`), `env:VARIABLE`, `node:TAG`, a single Xray inbound or an Adam backup. Select one inbound with `--source-tag`. Never put a private key or password on the command line.

```console
adam --non-interactive xray import --credentials /root/node.json --tag migrated
adam xray add --type vision --credentials - --tag west --port 9443
adam xray edit west --credentials node:old --port 8443
adam xray import --credentials backup:/root/adam-backup.tgz --source-tag old --tag restored
```

A partial JSON object accepts `type`, `port`, `uuid`, `privateKey` (32 bytes, unpadded base64url), `shortIds` (array of even-length hex strings up to 16 digits), `dest` (host:port), `serverNames` (array), or SS2022 `method` and `password` (base64). CLI overrides include `--uuid`, `--short-ids`, `--server-names`, `--dest` and `--port`. Public keys are derived locally. Add generates missing keys. Edit retains unspecified credentials. Use the normal locked port checks and firewall sync. Supply transport and certificate options separately. Decrypt encrypted backups privately before selecting a node.

When entering a REALITY SNI or destination, Adam checks Cloudflare aliases, address ranges, AS13335 via Team Cymru DNS, and HTTPS headers. On a match, enter another name or cancel with 0. CLI requests fail unless you explicitly specify `--allow-cloudflare`. A Cloudflare target can expose a public relay. DNS changes, shared networks, blocked lookups and masked headers can cause false positives or missed detections.

### Automation and Realm relays

`adam status --json` and `adam doctor --json` return credential-free monitoring data with `schema_version: 1`. Doctor checks configured REALITY targets for TLS 1.3, HTTP/2, certificate validity, redirects and handshake latency. Only `adam doctor --nearby` tries additional public DNS answers for configured targets (serial, at most three, one second apart). No address range is scanned. `adam realm doctor` checks enabled TCP backends and reports connection RTT. UDP reachability is not inferred from TCP.

```console
adam --non-interactive realm add --listen 0.0.0.0:8443 --remote backend.example.org:443 --through 192.0.2.10 --send-proxy-version 2
adam export --format mihomo --raw --override-addr relay.example.org:8443
```

New Realm installations and version selections require **v2.9.6+** for the PROXY protocol memory leak fix. Existing pins are retained. New configurations specify `zero_copy = true` and `udp_timeout = 60` seconds. Realm v2.9.6 selects splice automatically for plain Linux TCP and handles WS/TLS/WSS separately. The setting does not force splice. Saved UDP timeouts are preserved. Paired IPv4 and IPv6 listeners sharing a port and protocol use `ipv6_only = true` on the IPv6 endpoint.

Enable `send_proxy` only for a backend configured to accept PROXY protocol, such as an Xray/REALITY inbound with PROXY support enabled. **Keep it off for Snell.** Adam rejects confirmed local Snell targets when adding, editing or importing rules. Check remote and unrecognized targets yourself.

Use a local source IP for `--through`. Enable PROXY v1/v2 only if the backend accepts it. The override replaces the primary endpoint, retaining SNI and separate download settings. **Exports contain credentials.** Keep SSH-collected output private. Raw Mihomo gives YAML list entries, Surge gives proxy lines and singbox gives a JSON array. Only supported node types are included.

### Server outbound routes

```console
adam xray outbound add --name home --domains example.org,geosite:youtube --file /root/upstream.json
adam xray outbound edit --name home --domains all --failure closed
adam xray outbound list
adam xray outbound doctor
adam xray outbound remove --name home
```

Use a 0600 JSON file or `--file -`. Example shape: `{"protocol":"socks","address":"PUBLIC_IP","port":1080,"user":"USER","password":"PASSWORD"}`. Use a distinct public upstream IP, never this host. Supported profiles include SOCKS5 (`socks`), HTTP (`http`), own `vless` nodes (`uuid`, `sni`, optionally REALITY `publicKey` and `shortId`), and one `wireguard`/WARP peer (`secretKey`, `publicKey`, `local` CIDR array, optional three-byte `reserved`). Protect unencrypted upstream connections with a trusted network.

Private-network and China block rules precede exit rules. Domain rules require a visible domain. Unmatched traffic stays direct unless covered by `all`. Matched traffic fails closed by default. **`--failure direct` can expose the server IP** when Xray's observatory detects failure. While routes exist, client DNS ports 53/853 are blocked, proxy domains are passed upstream, and WireGuard DNS uses 1.1.1.1 through the tunnel. Client-side DNS and DoH need separate controls. Doctor checks each upstream in isolation against api.ipify.org. Removal may restore direct access.

### Memory optimization

Open **Tuning → Memory optimization** immediately above XanMod. On 512 MiB–1 GiB hosts, optimize before installing a kernel. Review the status and preview before applying.

```console
adam tune memory status --json
adam tune memory apply --preset recommended --dry-run
adam tune memory apply --yes
adam tune memory apply --preset custom --swap-mb 1024 --zram-pct 50 --zram-algo auto --swappiness 60 --yes
adam tune memory resize --swap-mb 512 --yes
adam tune memory remove --yes
```

The recommended preset uses one zram device (half of RAM, 256–2048 MiB, priority 100, zstd → lz4 → lzo-rle → lzo) and `/swapfile.adam` (priority 10). The target is 1 GiB below 1800 MiB of usable RAM and 2 GiB otherwise. Existing disk swap counts toward the target. Use an explicit custom size to override it. The limit is 25% of available disk, reserving at least 15% of the volume or 1 GiB, whichever is larger. Round down to 64 MiB and skip disk swap below 256 MiB. Custom files use 256–2048 MiB in 64 MiB steps with at least 512 MiB left. Shrinking in place requires 512 MiB free upfront, or 768 MiB with a bridge. A temporary 256 MiB swap bridges a resize only when active pages exceed free zram capacity. Swapoff stops if usage exceeds 85% of available memory. No partition or provider `/swapfile` is modified. Only `--replace-existing` allows replacing an unmanaged `/swapfile.adam`, which is saved for removal.

Use `--preset disk` or `--preset zram` for a single tier. `--swap-mb 0` or `--zram-pct 0` disables that tier. Swappiness defaults to 60 with zram or 10 with disk alone. Adam temporarily disables zswap for zram. Adam defers zram if `/run/reboot-required.pkgs` lists a linux-image package or a vmlinuz symlink points to a newer kernel of the same flavor. For XanMod, Adam compares revision numbers numerically within the same architecture. A generic symlink does not block a running XanMod kernel. Before applying settings, Adam checks the running kernel for a zram device or a loadable module. If zram is unavailable, occupied or fails to load, the recommended preset falls back to disk with a warning. Explicit zram requests still require zram. The memory menu and `adam tune memory status` show the kernel type, zram availability and reason. Adding `--json` reports `kernel_type` (xanmod, generic, other or unknown), `zram_available` and `zram_reason` without loading modules. Changes require root and CAP_SYS_ADMIN and are blocked in containers even with this capability. Without systemd, zram, persistent THP settings and OOM protection are skipped. The optional `--with-earlyoom` requires an existing /usr/bin/earlyoom. No packages are installed.

Dedicated sysctl and THP settings and systemd OOM adjustments protect SSH and managed services without restarting them. Keep `/var/lib/adam/memory-state.json` private for rollback. Self-uninstall stops application services first and removes managed memory settings, including local edits. If the state is corrupt or swapoff is unsafe, Adam disables its memory units and prints manual cleanup guidance. If managed files such as `/etc/sysctl.d/99-z-adam-memory.conf` changed, review them before using `adam tune memory remove --force` to discard edits. Doctor and fleet report swap pressure, priority, kernel readiness, service health, live OOM scores and configuration drift. Fleet reports memory advisories without blocking upgrades. Keep `/swapfile.adam` and `/var/lib/adam/memory-backups` root-owned with modes 0600 and 0700 respectively. All four commands support credential-free `--json` (schema 1).

### SSH key login in Tuning

**Keep the current session and recovery console open.** Allow the new TCP port in the cloud security group first. Run `adam tune ssh` for listeners, socket/service state, effective authentication, key fingerprints and firewall status (`--status` for a report only). Choose 1 to change the port, 2 to disable passwords using an existing root key, 3 for both, 4 to view/import keys or 5 to restore a backup. Use port 22 or 1024–65535. Password login changes only with `--disable-password`. Key import alone takes effect immediately.

Paste an OpenSSH public key or use `--key-file PATH` or `--key-file -`. Accepted types are Ed25519, ECDSA P-256/384/521, security key Ed25519/ECDSA and RSA ≥2048. RSA below 3072 needs separate approval or `--allow-weak-key`. Restricted keys cannot be duplicated without their restrictions.

```console
adam --non-interactive --yes tune ssh --stage prepare --port 2222 --disable-password --key-file /root/admin.pub
ssh -o PreferredAuthentications=publickey -p 2222 root@SERVER_IP
adam tune ssh --stage commit --backup-dir /var/lib/adam/backups/ssh-TIMESTAMP-ID
adam tune ssh --rollback --backup-dir /var/lib/adam/backups/ssh-TIMESTAMP-ID
```

Preparation keeps the old ports and authentication, validates sshd, opens the new port and migrates socket activation to the SSH service when changing ports. In another terminal, verify real key login before typing `CONFIRM` or running the commit command with the printed backup directory. **Even --yes cannot commit automatically.** An independent systemd timer or OpenRC watchdog rolls back after about 180 seconds. Use the rollback command for manual recovery. Backup manifests under `/var/lib/adam/backups/ssh-*/` include file hashes, modes, unit state and network changes.

Commit verifies the final policy and listener. Add `--close-old-firewall-ports` at preparation to remove explicit old UFW/firewalld TCP port rules after verification. Review raw nftables/iptables deny policies first. SELinux port changes require semanage. Adam checks Include and Match rules, uses an early managed drop-in where applicable and refuses conflicting policies. Local banners cannot prove that the cloud network or your private key works.

### Optional REALITY server authentication

ML-DSA-65 post-quantum authentication is **off by default** for new Vision and XHTTP nodes using REALITY, including split routes. Add `--mldsa on` to `adam xray add` or enable it in the wizard. Existing nodes keep their settings. Use `adam xray edit TAG --mldsa on` or `--mldsa off` (edit menu → 6) and reimport the updated link. Disabling removes the server seed and verification key. Enabling adds a large verification key to the link and can cause handshake failures with some targets. This setting is independent of X25519MLKEM768.

### VLESS fallback for REALITY Vision

Fallback is off by default. After a successful REALITY handshake, Xray can forward a nonmatching VLESS first packet to a trusted plaintext TCP service. Ordinary browsers and failed REALITY handshakes still go to the [REALITY target](https://xtls.github.io/config/transports/reality.html). This option does not change that target, XHTTP routing, or client links and exports.

```console
adam xray add --type vision --tag web --port 443 --sni example.org --fallback 127.0.0.1:8080
adam xray edit web --fallback '[::1]:8081' --fallback-xver 1
adam xray edit web --fallback off
```

Use the Vision wizard or edit option **7**. Setting a destination replaces the fallback list. Omitting the flag preserves it on edit. Set `--fallback-xver` with the destination only when the receiver accepts PROXY protocol (0 off by default, 1 text, 2 binary). The Caddy shortcut uses enabled HTTP sites on loopback with xver 0. The original Host must match the site. Adam neither opens a firewall port nor manages the backend. Verify the backend separately.

### XHTTP split routing

In `adam xray add`, choose **3 → XHTTP CDN**. The default sends both directions through the CDN. Choose **2** at the route prompt to upload directly to the origin and download over HTTPS through the CDN. This reveals the origin address to anyone with the link. Use a client that supports Xray `downloadSettings` or Mihomo `xhttp-opts.download-settings`. Older clients can ignore the download route.

```text
adam xray add --type xhttp-cdn --domain cdn.example.com --client-port 443 --upload-host 192.0.2.9 --port 2053 --cert /etc/letsencrypt/live/cdn.example.com/fullchain.pem --key /etc/letsencrypt/live/cdn.example.com/privkey.pem
```

The origin IP or DNS-only hostname must accept direct connections on port 2053. Configure the CDN to forward requests from 443 to that same Xray listener, preserving the path and disabling caching and buffering. Both legs use the CDN hostname for SNI. Supply a certificate for that hostname trusted by clients. The automatic self-signed and plaintext origin modes remain available with split off. For `xhttp-tls`, the same CLI flags work when the domain is served by the CDN and the origin has a matching certificate.

New CDN/TLS nodes default to a 1,000,000-byte POST limit, a 20 ms minimum POST interval and a 30 s server interval for stream-up. To override values on creation, add `--xhttp-tuning '{"scMaxEachPostBytes":524288,"xmux":{"maxConnections":0,"maxConcurrency":12}}'`. Set exactly one connection or concurrency limit above zero. XMUX defaults to three connections, unlimited connection reuse count, 800 requests, 2,400 seconds of reuse and a 30-second keepalive. Reimport links after changing the port or rotating the path.

#### Two separate entries

In the XHTTP CDN wizard, options **3–6** select the upload and download entries in this order. The default remains unchanged.

| Route | Upload | Download | Public information in the link |
| --- | --- | --- | --- |
| `cdn-cdn` | CDN | CDN | Two HTTPS entries |
| `cdn-reality` | CDN | REALITY | Download address |
| `reality-cdn` | REALITY | CDN | Upload address |
| `reality-reality` | REALITY | REALITY | Both addresses |

```text
adam xray add --tag pair --type xhttp-cdn --route cdn-reality --domain edge.example.com --port 2053 --client-port 443 --download-host 192.0.2.9 --download-listen 8443 --sni target.example.com
adam xray relay pair
```

Replace the example addresses and use a REALITY target with TLS 1.3 and HTTP/2 on 443. The first command creates two RAW listeners on the same host. They terminate TLS or REALITY and forward to **one XHTTP inbound** over a Linux abstract Unix socket. Keep the same path, disable CDN caching and buffering, and forward each entry to the corresponding listener. Both legs use HTTP/2. A separate VPS can relay TCP to the main server. The second command prints a HAProxy example and makes no remote changes.

`--port` and `--download-listen` are distinct local ports. Set the public endpoints with `--upload-host`, `--client-port`, `--download-host` and `--download-port`. REALITY defaults to its listener port, CDN to 443. Use `--download-sni` for a different download hostname. CDN edges need trusted certificates. Configure the origin SNI to match `--domain` and use `--cert` and `--key` for strict origin verification. Dual REALITY needs no certificate and shares the key and short IDs across both entries.

Use Xray or Mihomo with XHTTP download support. Tested with Xray 26.11.9 and Mihomo 1.19.35. The exporter warns and skips paired nodes for sing-box and Surge, and for Mihomo when extra VLESS encryption or ML-DSA verification is enabled.

---

## Repository Structure & Development

The Go manager lives in `core/`. It owns the menu, service configuration, maintenance, certificates, backups, and live `adam apply`. Init systems, package managers, Certbot, and acme.sh run as external tools. Install acme.sh before using its DNS plugins. The optional TCPFit integration installs and invokes the upstream TCPFit program. Go renders OpenRC service declarations for `openrc-run` and crontab entries that call Adam directly.

- `core/cmd/adam/` contains the CLI and menus.
- `core/internal/` contains the protocol and shared system packages.
- `core/internal/i18n/en.tsv` provides the embedded Chinese and English message catalog.
- `core/contract/` runs the ten black-box suites with Docker on Debian 12, Rocky 9, and Alpine 3.22.
- `core/cmd/repotool/` builds binaries, checks formatting, and stages release assets including the v8.9 compatibility bridge.

```sh
go -C core run ./cmd/repotool lint
go -C core vet ./...
go -C core test -race ./...
go -C core run ./cmd/repotool build /tmp/adam-build
ADAM_CONTRACT_IMAGES="debian:12-slim rockylinux:9 alpine:3.22" go -C core test -count=1 -v -timeout=20m ./contract -run '^TestContracts$'
```

---

## File Locations

| Path | Contents |
| --- | --- |
| `/usr/local/bin/{adam,zt,pz,cxpz,cq}` | Entry points to `adam-core` |
| `/usr/local/bin/adam-core` | Static Go manager installed by the bootstrap |
| `/etc/nowhere/` | Nowhere configuration, keys, and certificates |
| `/etc/snell/` | Snell main configuration; extra ports under `ports/` |
| `/opt/adam-xray/`, `/etc/adam-xray/` | Isolated Xray binary, node configs, forwards, and certificates |
| `/etc/adam-realm/` | Realm merged TOML config and per-rule metadata |
| `/etc/adam-caddy/`, `/etc/adam-cloudflared/` | Caddy reverse proxy sites and Cloudflare Tunnel env |
| `/etc/adam/` | Maintenance config, language preference, alert notification config (`notify.env`, `0600`), tuning backups |
| `/var/log/adam-maintain.log` | Watchdog self-heal and auto-update event log (`0600`) |

---

## Notes

- **Nowhere v3.6.1 compatibility**: Both peers (Portal, Vector, Egress, share links, and `nowhere fingerprint`) must configure the exact same `morph`, `grade` (`core` default / `full`), and `cipher` (`aes` default / `chacha`) — there is no negotiation or fallback. Upstream `v3.6.0` introduced the UDP Socket Extension (breaking UDP wire compatibility with `v3.5.x` and earlier) and changed Morph defaults from `full` + `chacha` to `core` + `aes`; `v3.6.1` adds a per-Flow LRU cache for Direct UDP and interoperates with `v3.6.0`. Upgrade all peers together when crossing `v3.6.0`.
- **REALITY client compatibility**: Recent Xray versions require clients to offer `X25519MLKEM768` in the handshake (and optional ML-DSA-65 `pqv` verification); older clients may time out. Use a modern Xray-core client or pin an older version during Xray installation.
- **NTP Clock Sync**: REALITY enforces `"maxTimeDiff": 60000` (±60s). Check clock synchronization with `adam doctor`.
- **Cloud security groups**: The script manages the local firewall (`ufw` / `firewalld`) only; open ports in your cloud provider's security group separately.

---

## Acknowledgements

This project builds on or takes ideas from:

- [NodePassProject/Nowhere](https://github.com/NodePassProject/Nowhere) — Nowhere protocol
- [NodePassProject/Anywhere](https://github.com/NodePassProject/Anywhere) — Nowhere client
- [chikacya/nowhere-sh](https://github.com/chikacya/nowhere-sh) — Nowhere deployment script
- [Surge Snell](https://kb.nssurge.com/surge-knowledge-base/release-notes/snell) — Snell protocol
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — Xray core
- [zhboner/realm](https://github.com/zhboner/realm) — Realm forwarder
- [caddyserver/caddy](https://github.com/caddyserver/caddy) & [cloudflare/cloudflared](https://github.com/cloudflare/cloudflared) — Reverse proxy & Tunnel
- [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui) — Design reference for firewall, Fail2ban, and VLESS inbounds
- [Eric86777/vps-tcp-tune](https://github.com/Eric86777/vps-tcp-tune) — Design reference for Snell keep-alive and system tuning
- [Kylin010/tcpfit](https://github.com/Kylin010/tcpfit) — TCP tuning

## License

[AGPL-3.0](LICENSE)

## Disclaimer

This script is intended for learning and lawful use only. Please comply with the laws and regulations where you live. You are solely responsible for any consequences of using it.
