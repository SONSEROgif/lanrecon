#!/usr/bin/env bash
# ============================================================
#  netrecon.sh — full LAN inventory + scan
#  ONLY for authorized networks / your own devices.
#  usage:  sudo ./netrecon.sh [iface] [cidr] [fast|full]
#  example: sudo ./netrecon.sh wlan1 192.168.31.0/24 full
#  modes:  fast = top-1000 ports | full = all 65535 ports
# ============================================================
set -u

IFACE="${1:-$(ip route show default 2>/dev/null | awk '/default/{print $5; exit}')}"
CIDR="${2:-$(ip -4 -o addr show dev "${IFACE:-}" 2>/dev/null | awk '{print $4; exit}')}"
MODE="${3:-full}"

if [[ -z "$IFACE" || -z "$CIDR" ]]; then
  echo "usage: sudo $0 <iface> <cidr> [fast|full]"
  echo "example: sudo $0 wlan1 192.168.31.0/24 full"
  exit 1
fi

[[ $EUID -eq 0 ]] || { echo "run as root (sudo)"; exit 1; }

OUT="recon_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$OUT"
log(){ printf '\n\033[1;36m[*] %s\033[0m\n' "$*"; }

log "iface=$IFACE  cidr=$CIDR  mode=$MODE  out=$OUT"

# ---------- Phase 1: discovery ----------
log "Phase 1: discovery (ARP + ICMP sweep)"
command -v arp-scan >/dev/null 2>&1 && arp-scan --interface="$IFACE" --local 2>/dev/null > "$OUT/arp.txt" || true
nmap -sn "$CIDR" -oN "$OUT/ping.txt" -oG "$OUT/ping.gnmap" >/dev/null 2>&1 || true
ip neigh show dev "$IFACE" 2>/dev/null | awk '{print $1}' > "$OUT/neigh.txt" || true

{
  grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' "$OUT/arp.txt" 2>/dev/null || true
  grep -oE 'Host: ([0-9]{1,3}\.){3}[0-9]{1,3}' "$OUT/ping.gnmap" 2>/dev/null | awk '{print $2}' || true
  cat "$OUT/neigh.txt" 2>/dev/null || true
} | sort -uV > "$OUT/hosts.txt"

MYIP=$(ip -4 -o addr show dev "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
grep -vxF "$MYIP" "$OUT/hosts.txt" > "$OUT/hosts.tmp" && mv "$OUT/hosts.tmp" "$OUT/hosts.txt"

log "live hosts ($( (wc -l < "$OUT/hosts.txt") 2>/dev/null || echo 0 )):"
cat "$OUT/hosts.txt"
[[ -s "$OUT/hosts.txt" ]] || { echo "no hosts found"; exit 0; }

# ---------- Phase 2: per-host scan ----------
PORTS="-p-"; [[ "$MODE" == "fast" ]] && PORTS="--top-ports 1000"
log "Phase 2: per-host scan ($PORTS)"

while read -r ip; do
  [[ -z "$ip" ]] && continue
  log "scanning $ip"
  nmap -sS -sV -O -Pn -T4 $PORTS \
       --script="default,banner,http-title,http-headers" \
       --open --version-all --host-timeout 10m \
       "$ip" -oA "$OUT/scan_$ip" >/dev/null 2>&1 || true
done < "$OUT/hosts.txt"

# ---------- Phase 3: summary ----------
log "Phase 3: summary"
{
  echo "===== MAC / vendor ====="
  grep -E 'MAC Address' "$OUT/ping.txt" 2>/dev/null || true
  echo
  echo "===== open ports ====="
  for f in "$OUT"/scan_*.nmap; do
    [[ -e "$f" ]] || continue
    host=$(basename "$f" .nmap); host=${host#scan_}
    echo "--- $host ---"
    awk '/^[0-9]+\/(tcp|udp)[[:space:]]+open/ {print "   "$1"  "$3}' "$f"
  done
} | tee "$OUT/summary.txt"

log "done. results in ./$OUT/"
