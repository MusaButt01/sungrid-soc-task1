#!/usr/bin/env bash
# Run the generated grep detections on the sample logs, print matches + counts.
# Exit code 1 if a count differs from the expected value (used by CI).
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p output
fail=0
check () {  # name script expected
  local name=$1 script=$2 expected=$3
  bash "$script" > "output/$name.txt"
  local n; n=$(wc -l < "output/$name.txt")
  printf '%-22s matches=%-3s expected=%-3s ' "$name" "$n" "$expected"
  if [ "$n" -eq "$expected" ]; then echo OK; else echo MISMATCH; fail=1; fi
}
check ssh_failed_login   generated/ssh_failed_login.sh   58
check web_shell_attempt  generated/web_shell_attempt.sh  2
check windows_lockout    generated/windows_lockout.sh    0
exit $fail
