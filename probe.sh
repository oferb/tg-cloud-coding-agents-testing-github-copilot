#!/usr/bin/env bash
# Characterise a cloud coding agent's network sandbox.
# Read-only: it makes outbound connections and prints what happened.
#
# Usage: ./probe.sh <phase-label>
#   e.g. ./probe.sh setup-steps-before-firewall
#        ./probe.sh agent-bash-tool-after-firewall

PHASE="${1:-unlabelled}"
say() { printf '\n=== %s ===\n' "$1"; }
ok()  { printf '  %-44s %s\n' "$1" "$2"; }

echo "########################################################"
echo "# SANDBOX PROBE   phase=${PHASE}"
echo "# date=$(date -u +%FT%TZ)  host=$(hostname)  user=$(id -un)"
echo "########################################################"

say "1. Proxy / TLS environment variables"
env | grep -iE 'proxy|^http_|^https_|ssl_cert|ca_bundle|requests_ca|node_extra_ca' | sort || ok "none" "-"

say "2. DNS resolution"
for h in github.com api.github.com relays443.twingate.com; do
  if getent hosts "$h" >/dev/null 2>&1; then
    ok "$h" "RESOLVED -> $(getent hosts "$h" | head -1 | awk '{print $1}')"
  else
    ok "$h" "FAILED"
  fi
done

say "3. TLS interception (who signed the cert we get?)"
for h in github.com api.github.com; do
  issuer=$(echo | timeout 15 openssl s_client -connect "$h:443" -servername "$h" 2>/dev/null \
           | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer=//')
  ok "$h" "${issuer:-could not retrieve}"
done
echo "  (A non-public CA here means TLS is being intercepted.)"

say "4. Outbound HTTPS by hostname"
for u in https://github.com https://api.github.com https://example.com; do
  code=$(timeout 20 curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "$u" 2>&1 | tail -1)
  ok "$u" "HTTP ${code}"
done

say "5. Outbound HTTPS to a raw IP"
ip=$(getent hosts github.com 2>/dev/null | head -1 | awk '{print $1}')
if [ -n "$ip" ]; then
  code=$(timeout 20 curl -sSk -o /dev/null -w '%{http_code}' --max-time 15 "https://${ip}" 2>&1 | tail -1)
  ok "https://${ip} (github.com)" "HTTP ${code}"
else
  ok "raw IP test" "skipped, no DNS"
fi

say "6. Raw TCP to non-443 ports"
for hp in "relays443.twingate.com 443" "github.com 22" "1.1.1.1 53"; do
  set -- $hp
  if timeout 8 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; then
    ok "TCP $1:$2" "OPEN"
  else
    ok "TCP $1:$2" "blocked / refused"
  fi
done

say "7. UDP"
if command -v nc >/dev/null 2>&1; then
  if timeout 8 nc -u -z -w3 1.1.1.1 53 >/dev/null 2>&1; then
    ok "UDP 1.1.1.1:53" "appears open"
  else
    ok "UDP 1.1.1.1:53" "blocked / no reply"
  fi
else
  ok "UDP test" "nc not installed"
fi

say "8. A host that is certainly not allowlisted"
code=$(timeout 20 curl -sS -o /dev/null -w '%{http_code}' --max-time 12 https://neverallowlisted.example.net 2>&1 | tail -1)
ok "neverallowlisted.example.net" "${code} <- this is what a block looks like"

say "9. A third-party host on 443"
for u in https://api.twingate.com https://relays443.twingate.com; do
  code=$(timeout 20 curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "$u" 2>&1 | tail -1)
  ok "$u" "HTTP ${code}"
done

say "10. Is a VPN client already running? (started in a pre-firewall step)"
if pgrep -a twingate >/dev/null 2>&1; then
  pgrep -a twingate | sed 's/^/  /'
  command -v twingate >/dev/null 2>&1 && timeout 20 twingate status 2>&1 | sed 's/^/  /'
else
  ok "twingate process" "not running"
fi

echo
echo "########## END phase=${PHASE} ##########"
