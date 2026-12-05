#!/usr/bin/env bash
# ==============================================================================
# setup_strongswan_vps.sh — 1-command Post-Quantum strongSwan 6.0 VPN Gateway
# for c-esp Road-Warrior clients (Ubuntu 24.04 / 26.04)
#
# Configures:
#   - IKEv2 + RFC 9370 ML-KEM-768 (ADDKE1) + X25519 + AES-256-GCM
#   - RFC 7427 Ed25519 mutual raw public-key authentication (no X.509 CA needed)
#   - RFC 7296 §3.15 Configuration Payload pool (10.200.0.0/24 + DNS 1.1.1.1)
#   - RFC 4555 MOBIKE roaming + RFC 7383 fragmentation
#   - IPv4 forwarding + NAT MASQUERADE on default egress interface
#   - Prints a ready-to-paste Windows client.conf for cesp-vpn.exe / cesp-vpn-tray.exe
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

echo "[1/5] Installing strongSwan 6.0 (swanctl + charon-systemd + PQ plugins)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq strongswan-swanctl charon-systemd libstrongswan-extra-plugins \
  libstrongswan-standard-plugins python3 iptables curl

echo "[2/5] Generating Ed25519 keypairs for server and first client..."
mkdir -p /etc/swanctl/pubkey /etc/swanctl/pkcs8 /etc/swanctl/conf.d

KEY_OUT=$(python3 - <<'PY'
import os, base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

def gen():
    sk = Ed25519PrivateKey.generate()
    seed = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    spki = bytes.fromhex("302a300506032b6570032100") + pk
    pkcs8 = bytes.fromhex("302e020100300506032b657004220420") + seed
    return seed.hex(), pk.hex(), base64.b64encode(spki).decode(), base64.b64encode(pkcs8).decode()

s_seed, s_pk, s_spki, s_pkcs8 = gen()
c_seed, c_pk, c_spki, _ = gen()

with open("/etc/swanctl/pkcs8/server.pem", "w") as f:
    f.write(f"-----BEGIN PRIVATE KEY-----\n{s_pkcs8}\n-----END PRIVATE KEY-----\n")
with open("/etc/swanctl/pubkey/server.pem", "w") as f:
    f.write(f"-----BEGIN PUBLIC KEY-----\n{s_spki}\n-----END PUBLIC KEY-----\n")
with open("/etc/swanctl/pubkey/client.pem", "w") as f:
    f.write(f"-----BEGIN PUBLIC KEY-----\n{c_spki}\n-----END PUBLIC KEY-----\n")

print(f"{s_pk} {c_seed}")
PY
)
chmod 600 /etc/swanctl/pkcs8/server.pem
SRV_PK=$(echo "$KEY_OUT" | awk '{print $1}')
CLI_SEED=$(echo "$KEY_OUT" | awk '{print $2}')

echo "[3/5] Writing /etc/swanctl/conf.d/cesp-pq.conf..."
cat >/etc/swanctl/conf.d/cesp-pq.conf <<'EOF'
connections {
  cesp-roadwarrior {
    version = 2
    proposals = aes256gcm16-prfsha256-curve25519-ke1_mlkem768,aes256gcm16-prfsha256-curve25519,chacha20poly1305-prfsha256-curve25519
    pools = cesp_pool
    fragmentation = yes
    mobike = yes
    dpd_delay = 30s
    local {
      auth = pubkey
      id = server.c-esp.vpn
      pubkeys = server.pem
    }
    remote {
      auth = pubkey
      id = client.c-esp.vpn
      pubkeys = client.pem
    }
    children {
      net {
        local_ts = 0.0.0.0/0
        esp_proposals = aes256gcm16-curve25519-esn,chacha20poly1305-curve25519-esn,aes256gcm16-esn,chacha20poly1305-esn
      }
    }
  }
}

pools {
  cesp_pool {
    addrs = 10.200.0.0/24
    dns = 1.1.1.1, 9.9.9.9
  }
}
EOF

echo "[4/5] Enabling IPv4 forwarding and NAT MASQUERADE..."
sysctl -w net.ipv4.ip_forward=1 >/dev/null
echo "net.ipv4.ip_forward=1" >/etc/sysctl.d/99-cesp-vpn.conf
WAN_IF=$(ip route show default | awk '/default/ {print $5; exit}')
if [ -n "$WAN_IF" ]; then
  iptables -t nat -C POSTROUTING -s 10.200.0.0/24 -o "$WAN_IF" -j MASQUERADE 2>/dev/null || \
    iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -o "$WAN_IF" -j MASQUERADE
fi

echo "[5/5] Starting strongSwan 6.0..."
systemctl enable --now strongswan
systemctl restart strongswan
sleep 2
swanctl --load-all

PUB_IP=$(curl -4 -s --max-time 4 https://ifconfig.me || echo "YOUR_VPS_PUBLIC_IP")

cat <<EOF

================================================================================
  strongSwan 6.0 Post-Quantum Gateway READY!
  Save the following as client.conf on Windows and open with cesp-vpn-tray.exe
  or run: cesp-vpn.exe up client.conf
================================================================================
[Interface]
Adapter = c-esp VPN
Identity = client.c-esp.vpn
PrivateKey = ${CLI_SEED}
MTU = 1380

[Peer]
Endpoint = ${PUB_IP}:4500
Identity = server.c-esp.vpn
PublicKey = ${SRV_PK}
Cipher = aes256-gcm
PostQuantum = mlkem768
AllowedIPs = 0.0.0.0/0
MOBIKE = on
KillSwitch = off
================================================================================
EOF
