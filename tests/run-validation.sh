#!/usr/bin/env bash
# Replays the log-based prompt injection test against the deployed Wazuh integration.
# Usage: sudo ./run-validation.sh "http://<OLLAMA_HOST_IP>:11434" "<DISCORD_WEBHOOK_URL>"

set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <OLLAMA_URL> <DISCORD_WEBHOOK_URL>"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo -u wazuh /var/ossec/integrations/custom-llm-triage \
  "${SCRIPT_DIR}/prompt-injection-payload.json" \
  "$1" \
  "$2"

echo "Validation payload sent. Check Discord #soc-alerts and /var/ossec/logs/llm-triage-audit.jsonl."
