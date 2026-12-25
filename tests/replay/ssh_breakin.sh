#!/bin/bash
# Replay a brute force on a real account and then a successful login from the same address (rules 5763, then 100112).
# Nothing connects to SSH: these are log lines only, tagged like sshd's own. Simulated test data. Run on the tools VM.
#
#   bash ssh_breakin.sh <IPv4> [user]
set -e
IP=$1
ACCOUNT=${2:-labtest}
[[ $IP =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || { echo "usage: $0 <IPv4> [user]" >&2; exit 2; }
[[ $ACCOUNT =~ ^[a-z][a-z0-9_-]{0,19}$ ]] || { echo "user: lower-case letters, digits, _ and - only" >&2; exit 2; }

say() { logger -t "sshd[$((40000 + RANDOM % 20000))]" -p auth.info "$1 for $ACCOUNT from $IP port $((40000 + RANDOM % 20000)) ssh2"; }
for i in $(seq 1 8); do say 'Failed password'; sleep 0.3; done
sleep 5
say 'Accepted password'
echo "$(date -u +%FT%T.%3NZ) replayed 8 failed logins and one login as $ACCOUNT"
