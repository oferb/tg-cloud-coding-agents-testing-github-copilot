#!/usr/bin/env bash
# Round 2: what changes once a host is on the custom allowlist?
#
# Requires these on the repo's Copilot coding agent custom allowlist:
#   relays443.twingate.com
#   api.twingate.com
#   167.254.176.100
#
# Usage: ./probe2.sh <phase-label>

PHASE="${1:-unlabelled}"
ALLOWED_HOST=relays443.twingate.com
ALLOWED_HOST2=api.twingate.com
ALLOWED_IP=167.254.176.100
CONTROL_HOST=www.twingate.com          # deliberately NOT allowlisted

say() { printf '\n=== %s ===\n' "$1"; }
ok()  { printf '  %-46s %s\n' "$1" "$2"; }

tcp() {  # host port -> OPEN / blocked
  if timeout 8 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; then echo OPEN; else echo "blocked/refused"; fi
}
issuer() {
  echo | timeout 15 openssl s_client -connect "$1:443" -servername "$1" 2>/dev/null \
    | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer=//'
}
code() { timeout 20 curl -sS -o /dev/null -w '%{http_code}' --max-time 15 "$1" 2>&1 | tail -1; }

echo "########################################################"
echo "# ROUND 2: CUSTOM ALLOWLIST   phase=${PHASE}"
echo "# date=$(date -u +%FT%TZ)  host=$(hostname)"
echo "########################################################"

say "A. Does DNS now resolve the allowlisted names?"
for h in "$ALLOWED_HOST" "$ALLOWED_HOST2" "$CONTROL_HOST"; do
  if getent hosts "$h" >/dev/null 2>&1; then
    ok "$h" "RESOLVED -> $(getent hosts "$h" | head -1 | awk '{print $1}')"
  else
    ok "$h" "FAILED"
  fi
done
echo "  ($CONTROL_HOST is the control: it is NOT allowlisted)"

say "B. THE KEY QUESTION - is allowlisted TLS still intercepted?"
for h in "$ALLOWED_HOST" "$ALLOWED_HOST2"; do
  ok "$h" "$(issuer "$h")"
done
echo "  A non-public CA => intercepted even when allowlisted."
echo "  a real public CA => allowlisted traffic passes through untouched."

say "C. Does allowlisting permit raw TCP, or only HTTP?"
ok "TCP ${ALLOWED_HOST}:443"  "$(tcp "$ALLOWED_HOST" 443)"
ok "TCP ${ALLOWED_HOST2}:443" "$(tcp "$ALLOWED_HOST2" 443)"
ok "TCP ${CONTROL_HOST}:443 (control)" "$(tcp "$CONTROL_HOST" 443)"

say "D. Does an allowlisted raw IP permit TCP?"
ok "TCP ${ALLOWED_IP}:443"    "$(tcp "$ALLOWED_IP" 443)"
ok "https://${ALLOWED_IP}"    "HTTP $(timeout 20 curl -sSk -o /dev/null -w '%{http_code}' --max-time 15 "https://${ALLOWED_IP}" 2>&1 | tail -1)"

say "E. Is the filter port-aware? (non-443 on an allowlisted host)"
ok "TCP ${ALLOWED_HOST}:30000" "$(tcp "$ALLOWED_HOST" 30000)"
ok "TCP ${ALLOWED_IP}:30000"   "$(tcp "$ALLOWED_IP" 30000)"
echo "  Note: nothing may be listening there, so 'blocked' is only suggestive."

say "F. HTTPS to the allowlisted hosts"
for u in "https://$ALLOWED_HOST" "https://$ALLOWED_HOST2" "https://$CONTROL_HOST"; do
  ok "$u" "HTTP $(code "$u")"
done

say "G. Proxy / CA environment (did anything change?)"
env | grep -iE 'proxy|ca_cert|ca_bundle|extra_ca|ssl_cert' | sort | sed 's/^/  /' || ok "none" "-"

echo
echo "########## END ROUND 2 phase=${PHASE} ##########"
