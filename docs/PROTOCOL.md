# VeilTLS v1 Protocol Specification

VeilTLS v1 is a covert, key-authenticated Layer-3 IP tunnel transported over standard HTTPS on TCP port 443. It combines WireGuard-style asymmetric key authentication (no usernames or passwords) with Shadowsocks/Trojan-style active-probe resistance.

## 1. Cryptographic Primitives

| Role | Primitive |
|------|-----------|
| Outer Transport | TLS 1.3 only (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256`), ALPN `http/1.1` |
| Static & Ephemeral Key Agreement | X25519 (RFC 7748, 32-byte raw keys, Base64-encoded for configuration) |
| Key Derivation | HKDF-SHA256 (RFC 5869) |
| AEAD Cipher (Handshake & Data) | ChaCha20-Poly1305 (RFC 8439, 32-byte key, 12-byte nonce, 16-byte tag) |
| Message Authentication | HMAC-SHA256 (RFC 2104) |
| TLS Channel Binding | SHA-256 digest of the server leaf X.509 certificate DER (`certHash`, 32 bytes) |

All multi-byte integers are unsigned big-endian (network byte order) unless specified otherwise.

## 2. Key Material

- **Server Static Keypair**: `(S_priv, S_pub)` — X25519 (32 bytes each).
- **Client Static Keypair**: `(C_priv, C_pub)` — X25519 (32 bytes each). Registered on the server as an authorized peer mapped to a unique tunnel IPv4 address.
- **Optional Preshared Key (`PSK`)**: 32-byte symmetric key per peer (defaults to 32 zero bytes `0x00 * 32` when unset) for post-quantum defense-in-depth.
- **Zero-secret rejection**: Any X25519 shared secret equal to 32 zero bytes MUST be rejected immediately.

## 3. Covert HTTPS Handshake (1-RTT, Active-Probe Resistant)

### 3.1 Client Request

After establishing a TLS 1.3 connection to `server:443` (optionally verifying an SHA-256 SPKI pin), the client computes `certHash = SHA256(server_leaf_cert_der)`.

The client generates:
- Ephemeral X25519 keypair `(E_c_priv, E_c_pub)`
- Random 16-byte `nonce`
- Current UTC Unix timestamp `ts` (signed 64-bit big-endian integer, seconds)

The client computes:
1. `ss_es = X25519(E_c_priv, S_pub)`
2. `ss_ss = X25519(C_priv, S_pub)`
3. Handshake encryption key:
   ```
   enc_key = HKDF-SHA256(
       ikm  = ss_es,
       salt = S_pub || certHash,
       info = "veiltls-v1-init-enc" || E_c_pub,
       len  = 32
   )
   ```
4. Encrypt client identity & anti-replay metadata:
   ```
   pt  = C_pub (32B) || ts (8B) || nonce (16B)       // 56 bytes
   aad = "veiltls-v1-init" || E_c_pub (32B) || S_pub (32B) || certHash (32B)
   ct  = ChaCha20Poly1305.Seal(enc_key, nonce12 = 12 zero bytes, pt, aad)   // 72 bytes
   ```
5. Compute client authentication MAC:
   ```
   auth_key = HKDF-SHA256(
       ikm  = ss_es || ss_ss || psk,
       salt = nonce || S_pub || certHash,
       info = "veiltls-v1-client-auth",
       len  = 32
   )
   auth_mac = HMAC-SHA256(
       key  = auth_key,
       data = 0x01 || E_c_pub || C_pub || ts || nonce || certHash
   ) // 32 bytes
   ```
6. Assemble raw request token (137 bytes):
   ```
   token = 0x01 (1B) || E_c_pub (32B) || ct (72B) || auth_mac (32B)
   ```
   Encode with standard Base64URL without padding (`RawURLEncoding`).

The client sends a standard HTTP/1.1 WebSocket upgrade request to the configured covert path (default `/api/v1/sync`):
```http
GET /api/v1/sync HTTP/1.1
Host: <sni-host>
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: <16 random bytes, Base64>
X-Veil-Token: <base64url(token)>
User-Agent: Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/131.0.0.0 Mobile Safari/537.36
```
(The token header name and path are configurable on both server and client to match any desired cover profile.)

### 3.2 Server Verification & Decoy Fallback

On ANY validation failure — wrong path, missing header, invalid length, bad version, low-order key, AEAD decryption failure, clock skew exceeding `max_clock_skew` (default 60s), replayed `(C_pub, nonce)`, unknown `C_pub`, or invalid `auth_mac` — the server **MUST NOT** return `401`/`403` or VPN-specific headers. Instead, it transparently serves the configured decoy website (static HTTPS site or decoy reverse proxy).

If verification succeeds:
1. Server records `(C_pub, nonce)` in its bounded replay cache (TTL >= `2 * max_clock_skew + 10s`).
2. Server generates ephemeral X25519 keypair `(E_s_priv, E_s_pub)`.
3. Server computes `ss_ee = X25519(E_s_priv, E_c_pub)` (providing Perfect Forward Secrecy).
4. Both sides derive 96 bytes of key material:
   ```
   km = HKDF-SHA256(
       ikm  = ss_ee || ss_es || ss_ss || psk,
       salt = nonce || E_c_pub || E_s_pub || certHash,
       info = "veiltls-v1-session",
       len  = 96
   )
   c2s_key            = km[0:32]   // Client-to-Server AEAD data key
   s2c_key            = km[32:64]  // Server-to-Client AEAD data key
   server_confirm_key = km[64:96]  // Key for encrypting config + server confirmation
   ```
5. Server encrypts assigned tunnel parameters:
   ```
   cfg_pt  = assigned_ipv4 (4B) || prefix_len (1B) || mtu (2B) || dns_ipv4 (4B)  // 11 bytes
   cfg_aad = "veiltls-v1-resp" || E_c_pub || E_s_pub || C_pub || certHash
   cfg_ct  = ChaCha20Poly1305.Seal(server_confirm_key, nonce12 = 12 zero bytes, cfg_pt, cfg_aad) // 27 bytes
   ```
6. Server constructs raw response token (59 bytes):
   ```
   resp_token = E_s_pub (32B) || cfg_ct (27B)
   ```
   Encode with `RawURLEncoding`.
7. Server replies with standard HTTP `101 Switching Protocols`:
   ```http
   HTTP/1.1 101 Switching Protocols
   Upgrade: websocket
   Connection: Upgrade
   Sec-WebSocket-Accept: <RFC 6455 SHA-1 accept value>
   X-Veil-Session: <base64url(resp_token)>
   ```
   and hijacks the underlying TLS 1.3 connection for framed tunnel I/O.

### 3.3 Client Completion

The client validates HTTP `101`, decodes `resp_token` (59 bytes), extracts `E_s_pub` and `cfg_ct`, computes `ss_ee = X25519(E_c_priv, E_s_pub)`, derives `(c2s_key, s2c_key, server_confirm_key)`, and decrypts `cfg_ct` with `cfg_aad`. Decryption authenticates both the server's static/ephemeral keys and the assigned tunnel IPv4, prefix length, MTU, and DNS server.

## 4. Encrypted Tunnel Framing (Data Plane)

After HTTP `101`, both peers exchange length-prefixed AEAD frames directly over the hijacked TLS 1.3 byte stream:

```
+--------------------+---------------------------------------------+
| ciphertext_len (2B)| ChaCha20-Poly1305(key, nonce, pt, aad)      |
+--------------------+---------------------------------------------+
```

- `ciphertext_len`: uint16 big-endian length of the AEAD ciphertext (including 16-byte Poly1305 tag). Maximum permitted `ciphertext_len` is `16384` bytes; frames with `ciphertext_len < 18` or `> 16384` MUST terminate the session immediately.
- `nonce` (12 bytes): `[0x00, 0x00, 0x00, 0x00] || uint64be(counter)`.
  - `counter` starts at `0` independently for each direction (`c2s` and `s2c`) and increments by 1 per frame.
  - Sessions MUST close before `counter` reaches `2^62` (and proactively rekey/reconnect well before exhaustion).
- `aad` (10 bytes): `uint64be(counter) || uint16be(ciphertext_len)`.
- Plaintext `pt`:
  ```
  +---------------+-------------+------------------+-------------------+
  | frame_type(1B)| pad_len(1B) | payload (N bytes)| random_pad (P B)  |
  +---------------+-------------+------------------+-------------------+
  ```
  - `frame_type`:
    - `0x01` (`FrameData`): Raw IPv4 packet (max MTU 1500 bytes).
    - `0x02` (`FramePing`): Keepalive request (optional 8-byte timestamp payload).
    - `0x03` (`FramePong`): Keepalive response (echoing ping payload).
    - `0x04` (`FrameClose`): Graceful shutdown notice.
  - `pad_len`: Random traffic-analysis padding length (`0..64` bytes), discarded by the receiver.
  - Receiver verifies `len(pt) >= 2 + pad_len` before slicing `payload = pt[2 : len(pt)-pad_len]`.

## 5. Server-Side Cryptokey Routing & Hardening

- **Anti-spoofing**: Every `FrameData` received from a peer MUST be a valid IPv4 packet (`version == 4`, `IHL >= 5`, `totalLen == len(payload)`) whose source IPv4 equals that peer's assigned tunnel IP.
- **Destination filtering**: Packets targeting loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), multicast (`224.0.0.0/4`), reserved (`240.0.0.0/4`), or configured blocked egress CIDRs (default RFC1918 private ranges) are dropped before reaching the TUN device.
- **Peer isolation**: By default, traffic between two VPN clients inside the tunnel subnet is dropped.
- **Single-session-per-peer replacement**: A newly authenticated session for an existing `C_pub` atomically replaces the previous session (just like WireGuard roaming), cleanly closing the stale socket.

## 6. Client Provisioning URI & QR Code Format (`veiltls://v1/`)

To provision mobile clients quickly without typing Base64 keys, `veiltls-server qr` generates a compact URI encoded as a terminal QR code:

```text
veiltls://v1/<host>:<port>?pub=<urlenc-base64>&priv=<urlenc-base64>[&psk=<urlenc-base64>][&sni=<host>][&pin=sha256%2F<urlenc-base64>][&path=<urlenc-path>][&th=<header>][&rh=<header>][&pad=<0..64>][&name=<label>]
```

Query parameter values MUST be `application/x-www-form-urlencoded` (notably `+` encoded as `%2B` in Base64 keys). IPv6 addresses in `<host>` are bracketed and percent-encoded per RFC 3986 (`%5B2001:db8::1%5D:443`), and clients also accept literal `[2001:db8::1]:443`.

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `<host>:<port>` | Yes | port `443` | Server hostname, IPv4, or bracketed IPv6 and TCP port |
| `pub` | Yes | — | Server X25519 static public key (32-byte Base64) |
| `priv` | Yes | — | Client X25519 static private key (32-byte Base64) |
| `psk` | No | empty | Optional 32-byte Base64 preshared key |
| `sni` | No | `<host>` | Optional TLS SNI hostname |
| `pin` | No | empty | Optional TLS SPKI pin (`sha256/<base64>`) |
| `path` | No | `/api/v1/sync` | Covert HTTPS upgrade path |
| `th` | No | `X-Veil-Token` | Request token HTTP header name |
| `rh` | No | `X-Veil-Session` | Response session HTTP header name |
| `pad` | No | `48` | Max per-frame traffic-analysis padding (`0..64`) |
| `name` | No | `HTTPS/443 (<host>)` | Suggested profile label in the Android app |

