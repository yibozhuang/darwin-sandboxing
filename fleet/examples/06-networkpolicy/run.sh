#!/bin/sh
EX_DIR=$(cd "$(dirname "$0")/.." && pwd)
. "$EX_DIR/lib.sh"
D="$EX_DIR/06-networkpolicy"
compile_rs "$EX_DIR/_shared/httpapp.rs" "$D/httpapp"
build_and_push "$D" net-app:1 >/dev/null
"$FLEET" apply -f "$D/06-networkpolicy.yaml"
sleep 4
echo "==> apps + policy created:"
"$FLEET" get apps | grep -E "db|api|web"
"$FLEET" get networkpolicies
echo
echo "Enforcement (pf between per-sandbox IPs) needs root. To verify isolation, run the"
echo "agent with sudo, then from inside each app try to reach db:5432:"
echo "  sudo fleet server --agent ...           # per-sandbox IPs + pf policy"
echo "  fleet exec api -- nc -z -w1 <db-ip> 5432   # allowed"
echo "  fleet exec web -- nc -z -w1 <db-ip> 5432   # DENIED by the policy"
