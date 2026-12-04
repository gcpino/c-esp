# c-esp

Zero-allocation, freestanding C11 implementation of an **IPsec ESP** data plane
(`libcesp.a`), an **RFC 4301 Security Policy Database**, and an optional
**RFC 7296 IKEv2 + Post-Quantum X-Wing (`ML-KEM-768 + X25519`)** control plane
(`libcesp_ike.a`).

No `malloc`/`free`, no OS sockets or timers inside the library core, compiled
with `-std=c11 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -Wvla`.

## Overview

`c-esp` splits IPsec into two independent static libraries:

- **`libcesp.a` (ESP data plane):** in-place RFC 4303 framing in a caller-owned
  `esp_context_t` (`1,944 B`) plus optional `esp_spd_t` (`516 B`). Supports
  constant-time **ChaCha20-Poly1305** (RFC 7634) and table-free **AES-256-GCM**
  (RFC 4106), two-phase **RFC 6479 1024-bit** anti-replay with 64-bit ESN,
  make-before-break SA rollover (`rx_sa_ring[4]`), and a 32-event binary trace
  ring.
- **`libcesp_ike.a` (IKEv2 control plane):** Sans-IO RFC 7296 state machine
  (`IKE_SA_INIT`, `IKE_AUTH` with PSK / `PRF_HMAC_SHA2_256`, `CREATE_CHILD_SA`
  PFS rekey with `N(REKEY_SA)`, `INFORMATIONAL` delete, DPD, retransmissions,
  TS narrowing into `esp_spd_t`, **RFC 3948 NAT-T** on UDP/4500, and
  **RFC 7383 IKEv2 Message Fragmentation** (`SKF` payload 53, out-of-order
  zero-alloc reassembly for PQ payloads over constrained MTUs). Uses
  `third_party/c-xwing` for crypto-agile key exchange: **X-Wing**, standalone
  **ML-KEM-768**, or **RFC 8031 X25519**.

## Packet Layout (RFC 4303)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|               Security Parameters Index (SPI)                 |  16 B Header
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Sequence Number (Low 32b)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Initialization Vector (64b)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Payload Data (Variable)                    |  Encrypted
+               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  (ChaCha20 /
|               |  Padding (0-15 B) | Pad Len   | Next Header   |   AES-CTR)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                Integrity Check Value (16 B)                   |  Poly1305 / GHASH
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

Static footprint on `x86_64` / `ARM64`:

- `esp_context_t`: `1,944 B` (`tx_sa` 280 B + `rx_sa_ring[4]` 1,120 B + `trace` 528 B + metadata 16 B)
- `esp_spd_t`: `516 B` (16 priority-ordered 5-tuple IPv4 rules)

## Build & Verify

```sh
git clone --recurse-submodules https://github.com/gcpino/c-esp.git
cd c-esp

make all          # builds build/libcesp.a, build/libcesp_ike.a, and examples
make test         # RFC vectors, ESN/replay, SA rollover, SPD, and IKEv2 + X-Wing tests
make symbol-check # verifies zero heap/OS symbols in libcesp.a and libcesp_ike.a
make ct-check     # dudect timing check, Valgrind ctgrind, and ASan/UBSan suite
make pcap benchmark # generates PCAP/keyfile for tshark and runs cpb + channel sim
make fuzz         # builds Clang libFuzzer harnesses for ESP and IKEv2
```

## Benchmarks & Verification

Channel reordering benchmark (`tests/sim_channel.c`, 5,000 packets, Gilbert-Elliott
burst loss + Gamma jitter, live SA rekey at packet 2,500):

```text
Reorder Jitter | 64-bit Win | 256-bit Win | c-esp 1024-bit
---------------+------------+-------------+---------------
sigma =   0.0  |    0.00%   |    0.00%    |     0.00%
sigma =  32.0  |   13.64%   |    0.00%    |     0.00%
sigma = 128.0  |   68.52%   |   14.80%    |     0.04%
sigma = 384.0  |   88.64%   |   58.94%    |     6.45%
```

End-to-end in-place throughput (`RDTSC`, encrypt + anti-replay + decrypt):

```text
Payload | ChaCha20-Poly1305 (RFC 7634) | AES-256-GCM table-free (RFC 4106)
--------+------------------------------+----------------------------------
   64 B |    1,661 cyc     25.95 cpb   |    243,922 cyc     3811.29 cpb
  512 B |    5,268 cyc     10.29 cpb   |  1,020,266 cyc     1992.71 cpb
 1400 B |    9,531 cyc      6.81 cpb   |  2,585,077 cyc     1846.48 cpb
```

Verification gates:

- **Constant-time:** `dudect` (`|t| <= 1.95` vs `4.5` threshold) + Valgrind
  `ctgrind` (0 secret-dependent branches or table lookups across both AEADs).
- **Fuzzing & Sanitizers:** Clang `libFuzzer` + ASan/UBSan covering both
  `esp_decrypt_in_place()` (`fuzz/fuzz_esp_decrypt.c`) and the IKEv2/NAT-T
  parser (`fuzz/fuzz_ikev2_recv.c`).
- **Live Interop:** tested over UDP/500 and UDP/4500 (NAT-T) against
  **strongSwan 5.9.13** (`charon` + `swanctl`) for both `AES_GCM_16-256` and
  `CHACHA20_POLY1305`, with live **TShark 4.2.2** decryption of `IKE_AUTH` `SK`
  and ESP frames.

## Layout

- `include/esp/` — public headers (`esp.h`, `esp_types.h`, `esp_crypto.h`, `esp_replay.h`, `esp_spd.h`, `esp_trace.h`, `esp_ikev2.h`)
- `src/` — ESP data plane (`esp_crypto.c`, `esp_crypto_aes_gcm.c`, `esp_replay.c`, `esp_packet.c`, `esp_session.c`, `esp_spd.c`, `esp_trace.c`)
- `src/ike/` — modular IKEv2 control plane (`ikev2_internal.h`, `ikev2_crypto.c`, `ikev2_wire.c`, `esp_ikev2.c`)
- `third_party/c-xwing/` — freestanding X-Wing / ML-KEM-768 / X25519 submodule
- `tests/` — RFC vectors, replay/ESN, rekey FSM, SPD, IKEv2, `dudect`, `ctgrind`, channel simulator
- `fuzz/` — `libFuzzer` harnesses (`fuzz_esp_decrypt.c`, `fuzz_ikev2_recv.c`)
- `examples/` — `baremetal_loopback.c`, `linux_udp_tun.c`, `ikev2_pq_demo.c`, `win_wintun_vpn.c`
- `docs/TRACEABILITY.md` — requirements-to-test matrix

## License

MIT.
