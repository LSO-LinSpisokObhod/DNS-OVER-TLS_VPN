# DoTVPN Protocol Specification

**Protocol version:** 1.0  
**Publication date:** December 3, 2026  
**Status:** Draft — Specification Only (no official implementation; third-party implementations are welcome)  
**Author:** LinLLC  

> ⚠️ **IMPORTANT NOTICE**
>
> DoTVPN exists **solely as a protocol specification (concept document)**, authored by **LinLLC**.
> The official client, core, server, and builds **will NOT be created by the author**.
>
> However, the creation of independent implementations — clients, cores, servers,
> libraries, builds, and integrations — by third parties and the community
> **IS WELCOMED**.
>
> Details — see [Section 13](#13-implementation-note).

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Terminology](#2-terminology)
3. [Protocol Architecture](#3-protocol-architecture)
4. [Configuration URI Format](#4-configuration-uri-format)
5. [Transport Layer](#5-transport-layer)
6. [Post-Quantum Handshake](#6-post-quantum-handshake)
7. [DNS Packet Format](#7-dns-packet-format)
8. [Payload Frame Format](#8-payload-frame-format)
9. [Stealth Mechanisms](#9-stealth-mechanisms)
10. [Multiplexing](#10-multiplexing)
11. [Error Handling and Reconnection](#11-error-handling-and-reconnection)
12. [Security Considerations](#12-security-considerations)
13. [Implementation Note](#13-implementation-note)

---

## 1. Introduction

**DoTVPN** is a concept for a post-quantum proxy protocol that encapsulates payload
into legitimate DNS traffic over TLS (DNS over TLS, RFC 7858). The protocol is
designed to provide:

- **Maximum stealth** against Deep Packet Inspection systems (DPI / TSPU)
- **Post-quantum cryptographic resistance** (protection against "Harvest Now, Decrypt Later" attacks)
- **Universal compatibility** — operates over port 853, which is critical for modern operating systems and corporate networks
- **Easy integration** — the configuration format is compatible with existing VPN clients

The protocol is not a modification of existing solutions (VLESS, Trojan, Shadowsocks),
but an independent conceptual design using DNS Wire Format (RFC 1035) as a transport
for payload data.

**This document describes the protocol only. No official software implementation
will be created by the author; however, independent third-party implementations
are welcome (see Section 13).**

---

## 2. Terminology

| Term | Definition |
|------|------------|
| **Client** | The connection initiator that encapsulates traffic into DNS queries (logical role in the specification) |
| **Server** | The receiving side that decodes DNS packets and forwards traffic to the Internet (logical role in the specification) |
| **DoT** | DNS over TLS (RFC 7858) — the transport protocol |
| **SNI** | Server Name Indication — a TLS extension |
| **ALPN** | Application-Layer Protocol Negotiation |
| **QNAME** | The domain name in a DNS query |
| **TXID** | Transaction ID — a 16-bit DNS transaction identifier |
| **PQ** | Post-Quantum cryptography |
| **ML-KEM** | Module-Lattice-Based Key-Encapsulation Mechanism (NIST FIPS 203) |
| **AEAD** | Authenticated Encryption with Associated Data |
| **TSPU** | Technical Means for Countering Threats — Russian state DPI infrastructure |
| **DPI** | Deep Packet Inspection |

---

## 3. Protocol Architecture

### 3.1. Protocol Stack

```
┌─────────────────────────────────────────────────┐
│  Application (HTTP, SOCKS5, TUN, etc.)          │
├─────────────────────────────────────────────────┤
│  Proxy Protocol (target host/port + payload)    │
├─────────────────────────────────────────────────┤
│  AEAD Encryption (AES-256-GCM)                  │
├─────────────────────────────────────────────────┤
│  Framing Layer (session ID + sequence number)   │
├─────────────────────────────────────────────────┤
│  DNS Wire Format (RFC 1035)                     │
├─────────────────────────────────────────────────┤
│  DNS over TLS (RFC 7858) — 2-byte length prefix │
├─────────────────────────────────────────────────┤
│  TLS 1.3 (PQ: X25519MLKEM768)                   │
├─────────────────────────────────────────────────┤
│  TCP (port 853)                                 │
└─────────────────────────────────────────────────┘
```

### 3.2. Component Roles (logical, within the specification)

- **Inbound** — accepts traffic from local applications (SOCKS5, HTTP, TUN)
- **Outbound** — sends traffic through the DoT tunnel (client) or to the Internet (server)
- **Transport** — manages the TLS connection with SNI rotation
- **Protocol** — handles DNS encapsulation and decoding
- **Crypto** — performs the PQ handshake and AEAD encryption

> All components are described solely as logical protocol roles.
> The specification author does not develop software modules;
> creation of software implementations by third parties is welcome.

---

## 4. Configuration URI Format

The URI format strictly follows **RFC 3986** (Uniform Resource Identifier: Generic Syntax).

### 4.1. General Scheme

```
dotvpn://<userinfo>@<host>[:<port>][?<parameters>][#<fragment>]
```

### 4.2. Components

| Component | Required | Description |
|-----------|----------|-------------|
| `scheme` | Yes | Must be `dotvpn` |
| `userinfo` | Yes | Session secret key (Pre-Shared Key) |
| `host` | Yes | Server domain name or IP address |
| `port` | No | TCP port (default `853`) |
| `parameters` | No | Parameter string separated by `&` |
| `fragment` | No | Human-readable profile name |

### 4.3. Parameters (Query String)

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `enc` | string | `x25519mlkem768` | PQ key exchange algorithm |
| `sni` | string (CSV) | `dns.google` | SNI pool for rotation (comma-separated) |
| `alpn` | string | `do-t` | ALPN protocol (must be `do-t`) |
| `qtype` | string | `TXT` | DNS record type used for encapsulation |
| `mtu` | int | `120` | Maximum payload size before encoding |
| `noise` | int | `10` | Frequency of legitimate DNS noise generation |
| `padding` | string | `random` | Packet padding mode |
| `mux` | bool | `true` | Enable multiplexing |

### 4.4. Examples

**Minimal configuration:**
```
dotvpn://my-secret-key@vpn.example.com
```

**Full configuration:**
```
dotvpn://pq-secret-key-9a8b7c@dns.example.com:853?enc=x25519mlkem768&sni=dns.example.com,resolver.example.net&alpn=do-t&qtype=TXT&mtu=120&padding=random&noise=10#MyStealthVPN
```

> The `sni` pool should contain domains covered by the server certificate.
> See `SECURITY.md`, Open Issue #1.

### 4.5. Parsing Rules

1. The scheme is always `dotvpn://`
2. `userinfo` is separated from `host` by `@` (last occurrence)
3. Parameters use percent-encoding per RFC 3986 §2.1
4. The `sni` value is a comma-separated list of domains
5. If no port is present, `853` is used
6. If no `fragment` is present, the profile is named `Unnamed DoT-VPN`

---

## 5. Transport Layer

### 5.1. TCP Connection

- **Port:** strictly `853` (standard DoT port)
- **Protocol:** TCP with keep-alive support
- **Recommendation:** use TCP Fast Open (TFO) where possible

### 5.2. TLS 1.3

| Parameter | Value |
|-----------|-------|
| Version | TLS 1.3 (RFC 8446) |
| Minimum version | TLS 1.3 (TLS 1.2 is not supported) |
| Key Exchange | `X25519MLKEM768` (hybrid PQ) |
| Cipher Suite | `TLS_AES_256_GCM_SHA384` |
| ALPN | `do-t` (mandatory) |
| SNI | Random selection from the `sni` pool |
| Session Resumption | Supported (PSK) |
| 0-RTT | Not used (replay attack protection) |

### 5.3. DNS over TLS Format (RFC 7858)

Each DNS message in the TLS stream is prefixed with a 2-byte length field:

```
┌──────────────────┬──────────────────────────────┐
│ Length (2 bytes) │ DNS Message (variable)       │
│ (network order)  │                              │
└──────────────────┴──────────────────────────────┘
```

- `Length` — DNS message length in bytes (big-endian)
- Maximum value: `16383` bytes (recommended)

---

## 6. Post-Quantum Handshake

After the TLS connection is established, an additional PQ handshake is performed
to protect the payload.

> ⚠️ This inner handshake as described below conflicts with the DNS-only framing
> rule of §5.3/§7. See `SECURITY.md`, Open Issue #2, for recommended resolutions.

### 6.1. Key Exchange Algorithm

**ML-KEM-768** (Kyber768, NIST FIPS 203) is used in hybrid mode with X25519.

### 6.2. Handshake Protocol

```
Client                                      Server
  │                                           │
  │  ◀──── [2B: PK Length] ─────────────────  │
  │  ◀──── [Server Public Key] ─────────────  │
  │                                           │
  │  (Client performs Encapsulate)            │
  │                                           │
  │  ──── [2B: CT Length] ──────────────────▶ │
  │  ──── [Ciphertext] ─────────────────────▶ │
  │                                           │
  │  (Server performs Decapsulate)            │
  │                                           │
  │  ═══════════════════════════════════════  │
  │  Both sides derive the symmetric key      │
  │  ═══════════════════════════════════════  │
  │                                           │
  │  ◀──── [2B: Verify Length] ─────────────  │
  │  ◀──── [Verify Token (AEAD)] ───────────  │
  │                                           │
  │  ──── [2B: Verify Length] ──────────────▶ │
  │  ──── [Verify Token (AEAD)] ────────────▶ │
  │                                           │
  │  ✅ Handshake complete                    │
```

### 6.3. Key Derivation

Symmetric keys are derived from `shared_secret` using HKDF-SHA256:

```
master_secret = HKDF-Extract(salt="dotvpn-v1", IKM=shared_secret)

encryption_key = HKDF-Expand(master_secret, info="dotvpn-payload-encryption", L=32)
authentication_key = HKDF-Expand(master_secret, info="dotvpn-payload-auth", L=32)
nonce_base = HKDF-Expand(master_secret, info="dotvpn-nonce-base", L=12)
```

### 6.4. AEAD Encryption

- **Algorithm:** AES-256-GCM
- **Nonce:** 12 bytes, formed as `nonce_base XOR sequence_number`
- **Additional Data (AD):** TXID (2 bytes) + Session ID (2 bytes)
- **Tag:** 16 bytes (embedded in ciphertext)

> ⚠️ A 16-bit sequence number wraps and would reuse the nonce. Mandatory rekeying
> or an extended counter is required. See `SECURITY.md`, Open Issue #3.

---

## 7. DNS Packet Format

### 7.1. DNS Header (12 bytes)

```
                                1 1 1 1 1 1
  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |              ID               |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |Q|  Opcode   |A|T|R| Z | RCODE |
 |R|           |A|C|A|   |       |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |            QDCOUNT            |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |            ANCOUNT            |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |            NSCOUNT            |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 |            ARCOUNT            |
 +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 7.2. QNAME Encapsulation (Client → Server)

Payload is encoded in Base32 (no padding) and split into labels of 50 characters:

```
QNAME: <label1>.<label2>.<label3>.<suffix>.
```

**Example:**
```
Input data: 32 bytes → Base32 → 52 characters
QNAME: JRFBG5DFNZZSC33SMV2GQ4YDN5SGS4TH.WH3A.dotvpn.local.
```

**Constraints:**
- Maximum label length: 63 bytes (50 used for headroom)
- Maximum QNAME length: 253 bytes
- Allowed characters: `A-Z`, `2-7` (Base32 alphabet per RFC 4648)

### 7.3. DNS Record Types

| QTYPE | Value | Usage |
|-------|-------|-------|
| `TXT` | 0x0010 | Primary (up to 255 bytes per string, multiple strings) |
| `A` | 0x0001 | Alternative (4 bytes of data per record) |
| `AAAA` | 0x001C | Alternative (16 bytes of data per record) |
| `HTTPS` | 0x0041 | Extended (SvcParams for data) |

### 7.4. Response Format (Server → Client)

The response carries data in the `ANSWER` section:

```
Answer Section:
  Name: pointer to QNAME (0xC00C)
  Type: TXT (0x0010)
  Class: IN (0x0001)
  TTL: 300 (recommended)
  RDLENGTH: variable
  RDATA: <length-byte><data-chunk>[<length-byte><data-chunk>...]
```

---

## 8. Payload Frame Format

### 8.1. Frame Structure

```
┌────────────┬────────────┬────────────┬───────────────────────┐
│ Session ID │ Seq Number │ Flags      │ Encrypted Payload     │
│ (2 bytes)  │ (2 bytes)  │ (1 byte)   │ (variable, ≤ MTU)     │
└────────────┴────────────┴────────────┴───────────────────────┘
```

### 8.2. Fields

| Field | Size | Description |
|-------|------|-------------|
| Session ID | 2 bytes | Logical session identifier (multiplexing) |
| Seq Number | 2 bytes | Frame sequence number within the session |
| Flags | 1 byte | Control flags (see below) |
| Payload | variable | Encrypted data (up to `mtu` bytes) |

### 8.3. Flags

| Bit | Name | Description |
|-----|------|-------------|
| 0 | `DATA` | Ordinary data |
| 1 | `SYN` | Open a new session |
| 2 | `FIN` | Close a session |
| 3 | `ACK` | Acknowledge receipt |
| 4 | `RST` | Reset session |
| 5 | `PSH` | Immediate delivery |
| 6-7 | Reserved | Reserved |

### 8.4. Proxy Header (first frame of a session)

The first frame of a new session contains a proxy header:

```
┌──────────────┬──────────────┬──────────────┬──────────────┐
│ Host Length  │ Target Host  │ Target Port  │ Payload      │
│ (1 byte)     │ (variable)   │ (2 bytes)    │ (variable)   │
└──────────────┴──────────────┴──────────────┴──────────────┘
```

- `Host Length`: 1-255 bytes
- `Target Host`: domain name or IP (text form)
- `Target Port`: 1-65535 (big-endian)

---

## 9. Stealth Mechanisms

### 9.1. SNI Rotation

The client stores a pool of domains in the `sni` parameter. On each new TLS
connection (or reconnection), a **random** domain from the pool is selected as SNI.

**Goal:** prevent linking suspicious activity to a single domain.

### 9.2. Noise Engine

The `noise` parameter controls the frequency of **legitimate** DNS queries to real
domains (e.g. `mozilla.com`, `apple.com`, `wikipedia.org`).

**Algorithm:**
1. With probability `noise%`, a real DNS query is sent before each VPN frame
2. Query type: `A` or `AAAA` for a random popular domain
3. The response is handled normally (not tunneled)

**Goal:** smooth the statistical traffic profile against ML-based TSPU analysis.

### 9.3. Padding

The `padding` parameter controls size obfuscation of DNS messages:

| Mode | Description |
|------|-------------|
| `none` | No padding |
| `random` | Random size up to MTU |
| `fixed` | Fixed size (alignment) |
| `adaptive` | Adaptive padding matching real DNS traffic sizes |

> Padding MUST be carried inside the DNS message — use EDNS(0) padding (RFC 8467)
> or TXT character-strings. Appending raw bytes after the DNS message produces
> malformed packets. See `SECURITY.md`, Open Issue #4.

### 9.4. Traffic Shaping

To emulate natural DNS traffic:
- Inter-query intervals: 50-500 ms (randomized)
- Packet sizes: distribution matching real DoT traffic
- DNS record TTL: 60-600 seconds (randomized)

---

## 10. Multiplexing

### 10.1. Principle

A single physical TLS tunnel serves multiple logical sessions (connections to
different target servers).

### 10.2. Session Identification

- Each logical session receives a unique `Session ID` (16 bits)
- Up to 65535 simultaneous sessions per TLS connection
- DNS transaction TXID is **not related** to Session ID (used only at the DNS layer)
- IDs MUST be allocated uniquely, not chosen at random (collision risk)

### 10.3. Flow Control

- Sliding window: 64 frames per session
- Acknowledgements (ACK) sent every 16 frames or 100 ms
- Retransmission timeout: 500 ms (with exponential backoff)

---

## 11. Error Handling and Reconnection

### 11.1. Error Types

| Code | Description | Action |
|------|-------------|--------|
| `0x00` | Success | — |
| `0x01` | General error | Close session |
| `0x02` | Connection forbidden | RST + close |
| `0x03` | Network unreachable | Retry after 3 s |
| `0x04` | Host unreachable | Retry after 3 s |
| `0x05` | Connection refused | RST + close |
| `0x06` | TTL expired | Close session |
| `0x10` | TLS error | Reconnect with new SNI |
| `0x11` | PQ handshake error | Reconnect |
| `0x12` | AEAD error | Reconnect |

### 11.2. Reconnection Strategy

```
1. Attempt #1: random SNI from pool
2. Wait: 3 seconds
3. Attempt #2: another random SNI
4. Wait: 6 seconds
5. Attempt #3: another random SNI
6. Wait: 12 seconds (exponential backoff)
7. ... (maximum 8 attempts)
```

---

## 12. Security Considerations

### 12.1. Cryptographic Strength

- **Key exchange:** X25519 (ECC) + ML-KEM-768 (PQ, NIST Level 3)
- **Symmetric encryption:** AES-256-GCM (256-bit key, 96-bit nonce)
- **KDF:** HKDF-SHA256
- **Harvest Now, Decrypt Later protection:** provided by ML-KEM-768

### 12.2. Attack Resistance

| Attack | Protection mechanism |
|--------|----------------------|
| Replay | Sequence-number-based nonce; 0-RTT disabled |
| MITM | TLS 1.3 + server certificate verification |
| Traffic analysis | Padding + Noise + Traffic Shaping |
| SNI blocking | SNI Rotation |
| Port blocking | Use of port 853 (critical for OS) |
| Quantum attack | ML-KEM-768 (post-quantum) |

### 12.3. Recommendations

1. **Always verify the server certificate** in any implementation
2. **Use at least 3 domains in the SNI pool**, all covered by the server certificate
3. **Do not disable the Noise Engine** in regions with active TSPU
4. **Track specification updates** for new PQ algorithms
5. **Read `SECURITY.md`** — stealth is a design goal, not a guarantee

---

## 13. Implementation Note

> ## 🚫 NO OFFICIAL IMPLEMENTATION IS PLANNED
>
> DoTVPN is **solely a protocol specification (concept document)** authored by **LinLLC**.
> The specification author **will not create** a client, core, server, builds,
> or any official software components.

> ## ✅ THIRD-PARTY IMPLEMENTATIONS ARE WELCOME
>
> The creation of independent DoTVPN implementations **by third parties and the
> community is welcome**: clients, cores, servers, libraries, SDKs, TUN/TAP
> interfaces, builds for any OS and architecture, mobile apps, GUI clients,
> plugins, and integrations into existing clients.
>
> The specification is open and intended for free implementation.

### 13.1. Component Status

| Component | By LinLLC | By third parties |
|-----------|-----------|------------------|
| Client | ❌ Not created | ✅ Welcome |
| Core | ❌ Not created | ✅ Welcome |
| Server | ❌ Not created | ✅ Welcome |
| Reference implementation | ❌ Not created | ✅ Welcome |
| Libraries and SDKs | ❌ Not created | ✅ Welcome |
| TUN/TAP interfaces | ❌ Not created | ✅ Welcome |
| Builds for OS / architectures | ❌ Not created | ✅ Welcome |
| Binary files (exe, elf, etc.) | ❌ Not created | ✅ Welcome |
| Mobile applications | ❌ Not created | ✅ Welcome |
| GUI clients | ❌ Not created | ✅ Welcome |
| CI/CD and build systems | ❌ Not created | ✅ Welcome |
| Docker images | ❌ Not created | ✅ Welcome |
| Protocol specification | ✅ Exists | ✅ Contributions welcome |

### 13.2. Recommendations for Third-Party Implementers

1. **Follow this specification (v1.0)** and the standards listed in Appendix B.1.
2. **Parse URIs strictly per RFC 3986** according to Section 4.
3. **Always verify the server certificate.** Do not use `InsecureSkipVerify` in production builds.
4. **Implement all stealth mechanisms** (SNI Rotation, Noise Engine, Padding, Traffic Shaping).
5. **Use ALPN `do-t` and port 853** by default.
6. **Follow the cryptographic scheme** of Section 6: X25519MLKEM768 + HKDF-SHA256 + AES-256-GCM.
7. **Label compatibility** as "DoTVPN v1.0 compatible" if the implementation follows the spec.
8. **Provide attribution to LinLLC** — a link to this specification (CC BY-SA 4.0 license).
9. **Perform an independent security audit** before publishing.
10. **Resolve the open issues** listed in `SECURITY.md` and document your decisions.

### 13.3. What Exists

| Artifact | Status |
|----------|--------|
| Protocol specification (this document) | ✅ Exists |
| `dotvpn://` configuration URI format | ✅ Defined in the specification |
| Packet and frame formats | ✅ Defined in the specification |
| Cryptographic scheme | ✅ Defined in the specification |

### 13.4. Disclaimer

The specification author (**LinLLC**) is not responsible for any third-party
implementations, their security, correctness, or use. Any implementation created
by third parties based on this document is not an official product of **LinLLC**
and is not supported by the author. Nevertheless, the creation of such
implementations **is welcome**.

---

## Appendix A. Packet Examples

### A.1. DNS Query with Encapsulated Data

```
Hex dump (example structure):
ab cd 01 00 00 01 00 00 00 00 00 00  # Header: TXID=0xabcd, QDCOUNT=1
0a                                    # Label length: 10
4a 52 46 42 47 35 44 46 4e 5a        # "JRFBG5DFNZ"
0a                                    # Label length: 10
53 43 33 33 53 4d 56 32 47 51        # "SC33SMV2GQ"
06                                    # Label length: 6
64 6f 74 76 70 6e                    # "dotvpn"
05                                    # Label length: 5
6c 6f 63 61 6c                       # "local"
00                                    # Null terminator
00 10 00 01                           # QTYPE=TXT, QCLASS=IN
```

### A.2. DNS Response with Data in a TXT Record

```
Hex dump (simplified):
ab cd 81 80 00 01 00 01 00 00 00 00  # Header: response, ANCOUNT=1
...                                   # Question section (repeat of query)
c0 0c                                 # Name pointer → offset 12
00 10                                 # Type: TXT
00 01                                 # Class: IN
00 00 01 2c                           # TTL: 300
00 22                                 # RDLENGTH: 34
21                                    # TXT string length: 33
... 33 bytes of data ...
```

---

## Appendix B. Compatibility

### B.1. Compatible Standards

- **RFC 1035** — Domain Names (DNS Wire Format)
- **RFC 4648** — The Base16, Base32, and Base64 Data Encodings
- **RFC 7858** — Specification for DNS over TLS
- **RFC 8446** — The Transport Layer Security (TLS) Protocol Version 1.3
- **RFC 8467** — Padding Policies for EDNS(0)
- **RFC 3986** — Uniform Resource Identifier (URI)
- **RFC 5869** — HMAC-based Key Derivation Function (HKDF)
- **FIPS 203** — Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)

### B.2. Integration with Existing Clients

The `dotvpn://` URI format may be integrated by third-party developers into:
- NekoBox / NekoRay
- Hiddify
- Clash / Clash Meta
- v2rayN / v2rayNG
- Shadowrocket
- Streisand

Integration requires adding a `dotvpn://` scheme parser per Section 4 and
implementing the transport per Sections 5-10.

**Official integration is not performed by LinLLC; however, third-party
integration and plugin creation are welcome.**

---

## Appendix C. Version History

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-12-03 | Initial publication by **LinLLC**. Stated: no official implementation (client, core, server, builds) will be created by the author; third-party implementations are welcome |

---

## Documentation License

This document, authored by **LinLLC**, is distributed under the **CC BY-SA 4.0**
license (Creative Commons Attribution-ShareAlike 4.0 International).

---

*End of specification*