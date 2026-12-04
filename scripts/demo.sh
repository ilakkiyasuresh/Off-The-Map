#!/usr/bin/env sh
# Rehearsal: reset, then run the scripted attacker. Add --auto-block to click Block automatically, --fast to skip pauses.
cd "$(dirname "$0")/.." && ./scripts/reset.sh && docker compose --profile demo run --rm attacker "$@"
