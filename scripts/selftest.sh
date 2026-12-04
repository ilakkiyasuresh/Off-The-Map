#!/usr/bin/env sh
# Full self-test of every feature (run from WSL / Linux / Git Bash, stack already up):
#   1. probe the decoys like an attacker (SSH realism, banners, SMB, honeytoken, AWS endpoint)
#   2. one request from this machine (should show as "Allowlisted" via the Docker bridge)
#   3. scripted attack with auto-block, then the same attacker back from a new IP
#   4. check every event, ATT&CK tag, link, block and dry run in the event store
cd "$(dirname "$0")/.." || exit 1
DC="${DC:-docker compose}"
fail=0
sh scripts/reset.sh >/dev/null; sleep 4
echo "== probe"; $DC --profile demo run --rm --entrypoint python attacker selftest.py --probe || fail=1
sh scripts/reset.sh >/dev/null; sleep 4
curl -s -o /dev/null http://localhost:8080/robots.txt
echo "== scripted attack (auto-block)"; $DC --profile demo run --rm attacker --fast --auto-block > selftest-attack.log 2>&1 || fail=1
echo "== returning attacker"; $DC --profile demo run --rm attacker-return --returning --fast --auto-block > selftest-return.log 2>&1 || fail=1
echo "== event store"; $DC --profile demo run --rm --entrypoint python attacker selftest.py --check || fail=1
[ $fail = 0 ] && echo "SELFTEST OK" || echo "SELFTEST FAILED (attack logs: selftest-attack.log, selftest-return.log)"
exit $fail
