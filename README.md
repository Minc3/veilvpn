# VeilVPN

**VeilVPN** is a cross-platform VPN suite for **Android**, **Windows (x64)**, and **Ubuntu / Linux (x64)** supporting **two distinct VPN protocols in one app**, paired with a **heavily hardened Go HTTPS/443 VPN server** deployed via Docker Compose:

1. **WireGuard Tunnel** — Native userspace WireGuard powered by the official `wireguard-go` / `com.wireguard.android:tunnel` libraries, with keypair generation, `.conf` import/export, and native camera QR code scanning on Android.
2. **VeilTLS (HTTPS/443 Key-Authenticated Stealth VPN)** — Covert Layer-3 VPN running over standard TLS 1.3 on TCP port `443` with WireGuard-style asymmetric X25519 keys (and optional PSK) — **zero usernames or passwords** — and active-probe-resistant decoy HTTPS fallback.

All VeilVPN apps support **portable config download/export & import** (`.veilvpn.json` full-fidelity bundle, standard WireGuard `.conf`, and `veiltls://v1/` URI) so you can move profiles cleanly between Android, Windows, and Ubuntu Linux. The Desktop apps also feature **Port-Based Routing** (e.g. route only outbound SSH port `22` through the VPN while keeping all other traffic local).

---

## Features

### Native Android App (`android/`)
- **Dual-protocol single app**: Switch cleanly between WireGuard and VeilTLS (HTTPS/443) tunnels from one unified dashboard.
- **Per-App Split Tunneling**:
  - `All Apps` (excludes VeilVPN itself automatically)
  - `Only Selected Apps` (strict allowlist with searchable installed-app picker)
  - `Exclude Selected Apps` (bypass list)
- **IP / CIDR Split Routing**:
  - Configurable `Included IPv4 CIDRs` (default `0.0.0.0/0`) and `Excluded IPv4 CIDRs` (with one-tap **Bypass Local LAN** preset).
  - Exact binary-prefix CIDR subtraction (`Included \ Excluded`) across both WireGuard and VeilTLS.
  - Automatic IPv6 leak sinkholing (`fd88::2/128` + `::/0`) when full-tunneling on dual-stack networks.
- **DNS Routing Control**:
  - **Over VPN (Server / Profile DNS)** — Routes DNS through the VPN tunnel using server-assigned (VeilTLS) or profile (WireGuard) DNS.
  - **Over VPN (Custom DNS)** — Routes custom DNS servers (e.g. `1.1.1.1`, `9.9.9.9`) inside the VPN tunnel, even with split IP routes.
  - **Bypass VPN (System / Local DNS)** — Keeps DNS off the tunnel and automatically excludes active underlying Wi-Fi/cellular DNS IPs.
- **Portable Config Download & Import**:
  - Download any single profile (or all profiles at once) as a portable `.veilvpn.json` bundle (preserving keys, split routes, DNS rules, auto-pause/auto-switch, and port rules), or export standard WireGuard `.conf` / `veiltls://v1/` URIs to copy cleanly to Windows, Ubuntu Linux, or another Android device.
  - Import `.veilvpn.json`, `.conf`, or `veiltls://` files via Android's Storage Access Framework (zero storage permissions needed).

### Desktop App for Windows & Ubuntu Linux (`desktop/`)
- **Single-binary Go (`CGO_ENABLED=0`) app** with native **WireGuard** (`golang.zx2c4.com/wireguard`) and **VeilTLS (HTTPS/443)** tunnels, embedded Material 3 dark desktop UI (launched in a dedicated app window on a strict loopback-only CSPRNG-authenticated server with CSRF & DNS-rebinding protection), plus full CLI support (`veilvpn gui`, `up`, `list`, `import`, `export`, `keygen`).
- **Port-Based Routing (Linux & Windows)**:
  - **Only Selected Ports**: Route ONLY outbound traffic matching configured destination ports (e.g. `tcp/22` for SSH, `tcp/3389` for RDP, `udp/53`, or ranges like `tcp/8000-8080`) through the VPN while keeping all other traffic on your local connection.
  - **Selected Ports + Included CIDRs**: Combine split-CIDR routing with port-based VPN overrides.
  - **Ubuntu / Linux**: Native kernel policy routing (`nftables` with `iptables` fallback, `fwmark`, dedicated routing table, and SNAT to TUN IP).
  - **Windows 10/11**: Pure-Go Wintun packet splitter with embedded `gVisor` TCP/UDP bypass netstack bound to the physical adapter via Winsock `IP_UNICAST_IF` — zero extra kernel drivers beyond bundled signed `wintun.dll`.
- **Portable Config Download & Import**: Download single profiles (`.veilvpn.json`, `.conf`, `.veiltls.txt`) or all profiles (`veilvpn-all-profiles.veilvpn.json`), copy to clipboard, or import directly from Android/Desktop exports.
- **Full Feature Parity**: Exact IP/CIDR split routing, Bypass Local LAN preset, DNS routing modes (`systemd-resolved` `resolvectl` on Ubuntu, Wintun DNS on Windows), Temporary Full Route override, Trusted Wi-Fi SSID/subnet auto-pause & conditional auto-switch, VeilTLS transient 5s/60s auto-retry, and encrypted-at-rest profile storage (Windows DPAPI / Linux AES-256-GCM).
- **Client Security**:
  - Hardware-backed Android Keystore AES-256-GCM encrypted profile storage (`0600` atomic writes, versioned GCM AAD).
  - `FLAG_SECURE` window protection (blocks screenshots & Recents thumbnail leaks of private keys).
  - Masked key inputs with visibility toggle, IME learning disabled, and `EXTRA_IS_SENSITIVE` clipboard handling.
  - Strict TLS 1.3 with optional **SHA-256 SPKI certificate pinning** (`sha256/...`).

### Hardened Go HTTPS/443 Server (`server/`)
- **VeilTLS v1 ONLY** (dedicated Go server for the HTTPS/443 VPN; see [docs/PROTOCOL.md](docs/PROTOCOL.md)).
- **Key-Only Auth (No Usernames/Passwords)**:
  - X25519 static + ephemeral 1-RTT handshake with Perfect Forward Secrecy (`ss_ee`, `ss_es`, `ss_ss`, optional `PSK`), HKDF-SHA256, HMAC-SHA256, and ChaCha20-Poly1305 AEAD framing with traffic-analysis padding.
  - Bound to the server leaf TLS certificate SHA-256 (`certHash`) to prevent MITM relay.
  - Cross-verified with deterministic Go ↔ Kotlin cryptographic test vectors.
- **Active-Probe Resistance**:
  - Any unauthenticated request, wrong path, bad token, replayed nonce, or expired timestamp transparently receives a normal decoy HTTPS response (built-in site, `os.OpenRoot`-jailed static directory with directory listing disabled, or SSRF-protected decoy reverse proxy) — never `401`/`403` or VPN-identifying headers.
  - Constant-time MAC comparison and dummy X25519/MAC execution on unknown peer keys to prevent peer-enumeration timing oracles.
- **Heavy Server-Side Hardening**:
  - **TLS 1.3-only** with `X25519MLKEM768` / `X25519` / `P-256` and session tickets disabled.
  - **All-threads permanent privilege drop**: Opens TUN, applies strict `nftables`/`iptables` firewall rules, and binds `:443`, then permanently drops to unprivileged UID/GID `65532` across **every OS thread** (`setresgid`/`setresuid`, `PR_CAPBSET_DROP`, `capset` clear-all, `PR_CAP_AMBIENT_CLEAR_ALL`, `PR_SET_NO_NEW_PRIVS=1`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`).
  - **Kernel Firewall & Packet Filter**: `INPUT` drop on `veiltun0`, `FORWARD` default-deny for `veiltun0`, strict IPv4 `0x45` (no IP options / LSRR / SSRR), fragment drop, `TTL <= 1` drop, cryptokey anti-spoofing, peer-to-peer isolation, auto-discovered local host IPv4 blocking, and RFC1918/metadata/bogon egress denylist.
  - **DoS & Replay Defenses**: IPv6 `/64` normalized LRU rate limiters, decoupled pre-auth vs authenticated connection caps, per-peer fail-closed `ReplayCache`, per-peer handshake rate limiter, poisoned-on-error `FrameConn`, and sustained malformed-packet peer disconnection.
  - **Hardened Docker Compose**: `cap_drop: [ALL]`, minimal `cap_add`, `read_only: true`, `ipc: none`, `cgroup: private`, custom 64-bit-only `seccomp-profile.json` blocking `CLONE_NEW*`, strict kernel `sysctls`, `ulimits`, `pids_limit`, memory/CPU caps, and loopback-only TLS 1.3 `HEALTHCHECK`.

---

## Quick Start — Server Deployment (Docker Compose)

```bash
cd server

# 1. Build the hardened Docker image
docker compose build

# 2. Generate server & client X25519 keypairs (and optional PSK)
docker compose run --rm veiltls keygen   # Server keypair
docker compose run --rm veiltls keygen   # Client keypair (or generate inside Android app)
docker compose run --rm veiltls gen-psk  # Optional preshared key

# 3. Provision TLS certificates in ./certs/fullchain.pem & ./certs/privkey.pem
#    For production use Let's Encrypt; for testing:
./scripts/gen-selfsigned.sh vpn.example.com ./certs

# 4. Create config.yaml from config.example.yaml and lock permissions
cp config.example.yaml config.yaml
chmod 600 config.yaml
# Edit config.yaml with server_private_key and peer public_key(s)

# 5. Start the hardened HTTPS/443 server
docker compose up -d
docker compose logs -f

# 6. Provision a new phone with a terminal QR code (prints YAML peer block + scannable QR!)
docker compose run --rm veiltls qr \
  -config /etc/veiltls/config.yaml \
  -host vpn.example.com \
  -name "pixel-phone" \
  -with-psk \
  -pin
# Add the printed peer block to config.yaml, restart (`docker compose restart`),
# and scan the QR code in VeilVPN (+ -> Scan QR Code).
```

To print the TLS SPKI pin for the Android app (required for self-signed certs, optional for CA-signed certs):
```bash
docker compose run --rm veiltls fingerprint -cert /etc/veiltls/certs/fullchain.pem
```

---

## Building & Installing the Desktop App (Windows & Ubuntu Linux)

### Ubuntu / Debian Linux
```bash
sudo apt install ./VeilVPN-v1.6.0-linux-amd64.deb
# Launch "VeilVPN" from the Ubuntu Applications menu (elevates cleanly via Polkit),
# or run from terminal:
sudo veilvpn
```

### Windows 10 / 11 (x64)
1. Extract `VeilVPN-v1.6.0-windows-amd64.zip` (keep `wintun.dll` next to `VeilVPN.exe`).
2. Double-click `Start-VeilVPN-Admin.bat` (or right-click `VeilVPN.exe` → **Run as administrator**).

### Building Desktop Packages from Source
```bash
./desktop/packaging/build-release.sh 1.6.0
# Outputs to dist/v1.6.0/:
#   VeilVPN-v1.6.0-linux-amd64.deb
#   VeilVPN-v1.6.0-linux-amd64.tar.gz
#   VeilVPN-v1.6.0-windows-amd64.zip
```

---

## Building the Native Android App

Requires JDK 17 and Android SDK (API 35, minSdk 29 / Android 10+).

```bash
cd android

# Run unit tests (including Go ↔ Kotlin cross-platform crypto vectors and CIDR routing tests)
./gradlew testDebugUnitTest

# Build debug APK
./gradlew assembleDebug

# Build signed release APK (provide your own release keystore via environment variables)
RELEASE_STORE_FILE=/path/to/release.jks \
RELEASE_STORE_PASSWORD=... \
RELEASE_KEY_ALIAS=... \
RELEASE_KEY_PASSWORD=... \
./gradlew assembleRelease
```

---

## Repository Layout

```
├── docs/PROTOCOL.md            # Formal VeilTLS v1 cryptographic & wire protocol spec
├── desktop/                    # Cross-platform Go Desktop App (Windows x64 & Ubuntu Linux x64)
│   ├── cmd/veilvpn/            # Desktop GUI & CLI entrypoint
│   ├── internal/               # model, routing (CIDR + Port rules), crypto, configio, store, tunnel, ui
│   └── packaging/              # Ubuntu .deb, Polkit policy, Windows Admin launcher & build-release.sh
├── server/                     # Hardened Go HTTPS/443 VPN server + Docker Compose
│   ├── cmd/veiltls-server/     # CLI: serve, keygen, gen-psk, fingerprint, healthcheck, version
│   ├── internal/               # config, crypto, decoy, netfilter, privdrop, ratelimit, server, tun
│   ├── Dockerfile              # Multi-stage static Go + stripped Alpine runtime
│   ├── docker-compose.yml      # Hardened container deployment on TCP port 443
│   ├── seccomp-profile.json    # Tight 64-bit seccomp syscall whitelist
│   └── config.example.yaml     # Documented production config template
└── android/                    # Native Kotlin + Jetpack Compose Android app
    └── app/src/main/java/com/veilvpn/android/
        ├── crypto/             # VeilTLS v1 X25519 + HKDF-SHA256 + ChaCha20-Poly1305
        ├── routing/            # Exact IPv4 CIDR split-route calculator
        ├── data/               # Android Keystore AES-256-GCM encrypted profile store
        ├── vpn/                # VpnManager, WireGuardController, VeilTlsVpnService, VeilTlsClient, NetworkDnsHelper
        └── ui/                 # Material 3 Compose dashboard, profile editor, app picker
```

---

## License

MIT — see [LICENSE](LICENSE).
