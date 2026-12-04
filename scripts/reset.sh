#!/usr/bin/env sh
# Wipe all demo data (events, sessions, bait, blocks) in ~1 s. Decoys keep running.
curl -fsS -X POST "${ENGINE:-http://localhost:8000}/api/reset" && echo " demo data cleared"
rm -rf "$(dirname "$0")/../loot"
