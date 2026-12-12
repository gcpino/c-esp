#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./build/cesp_tunnel}"
if [ ! -x "$BIN" ]; then
  echo "[FAIL] Tunnel binary not found: $BIN (run 'make tunnel' first)" >&2
  exit 1
fi

NS_A="cesp_init"
NS_B="cesp_resp"
LOG_A="/tmp/cesp_tun_init.log"
LOG_B="/tmp/cesp_tun_resp.log"
PID_A=""
PID_B=""
IPERF_PID=""

cleanup() {
  set +e
  [ -n "$IPERF_PID" ] && kill "$IPERF_PID" 2>/dev/null || true
  [ -n "$PID_A" ] && kill -TERM "$PID_A" 2>/dev/null || true
  [ -n "$PID_B" ] && kill -TERM "$PID_B" 2>/dev/null || true
  wait "$PID_A" "$PID_B" 2>/dev/null || true
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
}
trap cleanup EXIT

ip netns del "$NS_A" 2>/dev/null || true
ip netns del "$NS_B" 2>/dev/null || true

ip netns add "$NS_A"
ip netns add "$NS_B"

ip link add veth_a type veth peer name veth_b
ip link set veth_a netns "$NS_A"
ip link set veth_b netns "$NS_B"

ip netns exec "$NS_A" ip link set lo up
ip netns exec "$NS_B" ip link set lo up
ip netns exec "$NS_A" ip addr add 10.99.0.1/24 dev veth_a
ip netns exec "$NS_B" ip addr add 10.99.0.2/24 dev veth_b
ip netns exec "$NS_A" ip link set veth_a up
ip netns exec "$NS_B" ip link set veth_b up

rm -f "$LOG_A" "$LOG_B"

# Launch Responder in NS_B, then Initiator in NS_A
ip netns exec "$NS_B" "$BIN" --role responder --tun tun0 \
  --bind 10.99.0.2:4500 --peer 10.99.0.1:4500 --psk netns-pq-test --rekey-packets 500 >"$LOG_B" 2>&1 &
PID_B=$!
sleep 0.4

ip netns exec "$NS_A" "$BIN" --role initiator --tun tun0 \
  --bind 10.99.0.1:4500 --peer 10.99.0.2:4500 --psk netns-pq-test --rekey-packets 500 >"$LOG_A" 2>&1 &
PID_A=$!

# Wait for both tun0 interfaces to appear and configure overlay IPs (MTU 1380 leaves room for ESP+UDP)
for _ in $(seq 1 30); do
  if ip netns exec "$NS_A" ip link show tun0 >/dev/null 2>&1 && \
     ip netns exec "$NS_B" ip link show tun0 >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done

ip netns exec "$NS_A" ip addr add 10.200.0.1/24 dev tun0
ip netns exec "$NS_B" ip addr add 10.200.0.2/24 dev tun0
ip netns exec "$NS_A" ip link set tun0 mtu 1380 up
ip netns exec "$NS_B" ip link set tun0 mtu 1380 up

# Wait for IKEv2 + X-Wing handshake to complete
for _ in $(seq 1 40); do
  if grep -q "ESTABLISHED" "$LOG_A" 2>/dev/null && grep -q "ESTABLISHED" "$LOG_B" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

if ! grep -q "ESTABLISHED" "$LOG_A"; then
  echo "[FAIL] Tunnel did not establish:"
  cat "$LOG_A" "$LOG_B"
  exit 1
fi

echo "=== 1. ICMP ping across X-Wing + ChaCha20-Poly1305 IPsec TUN ==="
ip netns exec "$NS_A" ping -c 5 -i 0.15 -W 2 10.200.0.2

if command -v iperf3 >/dev/null 2>&1; then
  echo "=== 2. TCP iperf3 throughput + live PQ-PFS rekey across TUN ==="
  ip netns exec "$NS_B" iperf3 -s -B 10.200.0.2 -1 >/dev/null 2>&1 &
  IPERF_PID=$!
  sleep 0.4
  ip netns exec "$NS_A" iperf3 -c 10.200.0.2 -t 3 -M 1320
  wait "$IPERF_PID" || true
  IPERF_PID=""
fi

kill -TERM "$PID_A" "$PID_B"
wait "$PID_A" "$PID_B" || true
PID_A=""
PID_B=""

echo "=== Initiator log ==="
cat "$LOG_A"
echo "=== Responder log ==="
cat "$LOG_B"

if command -v iperf3 >/dev/null 2>&1; then
  if ! grep -q "Live PQ-PFS REKEY" "$LOG_A"; then
    echo "[FAIL] Expected at least one live PQ-PFS rekey during iperf3 transfer"
    exit 1
  fi
fi
echo "[PASS] Live Linux TUN + ip netns Post-Quantum IPsec tunnel verified!"
