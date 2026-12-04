#!/usr/bin/env sh
# Wipe all demo data (events, sessions, bait, blocks) in ~1 s. Decoys keep running.
cd "$(dirname "$0")/.." || exit 1
# Use the dashboard token from the environment or .env, if one is set.
TOKEN="${OTM_DASHBOARD_TOKEN:-$(grep -s '^OTM_DASHBOARD_TOKEN=' .env | cut -d= -f2-)}"
if [ -n "$TOKEN" ]; then
  curl -fsS -X POST -H "Authorization: Bearer $TOKEN" "${ENGINE:-http://localhost:8000}/api/reset" && echo " demo data cleared"
else
  curl -fsS -X POST "${ENGINE:-http://localhost:8000}/api/reset" && echo " demo data cleared"
fi
rm -rf loot
