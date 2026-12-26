#!/bin/zsh
# Start the OpenAI Secure MCP Tunnel for LocalBridge, detached, with the LocalBridge token injected.
#
# Secrets: the runtime API key lives in the macOS Keychain (service "localbridge-tunnel").
# On first run you're prompted for it (hidden) and for the tunnel ID; nothing is echoed or written to disk.
#
# Usage: scripts/start-tunnel.sh [state_dir]     (default ~/.localbridge)
#        scripts/start-tunnel.sh --stop [state_dir]
set -euo pipefail

STOP=0
if [[ "${1:-}" == "--stop" ]]; then STOP=1; shift; fi
STATE="${1:-${LOCALBRIDGE_HOME:-$HOME/.localbridge}}"
PIDFILE="$STATE/tunnel.pid"
LOG="$STATE/tunnel.log"
KC_SERVICE="localbridge-tunnel"
KC_ACCOUNT="control-plane-api-key"

if [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  if (( STOP )); then kill "$(cat "$PIDFILE")"; rm -f "$PIDFILE"; echo "Tunnel stopped."; exit 0; fi
  echo "Tunnel already running (pid $(cat "$PIDFILE")). Use --stop first to restart."; exit 0
fi
(( STOP )) && { echo "Tunnel is not running."; exit 0; }

[[ -f "$STATE/http_token" ]] || { echo "No LocalBridge token in $STATE. Run: LOCALBRIDGE_HOME=$STATE localbridge token"; exit 1; }

if ! security find-generic-password -s "$KC_SERVICE" -a "$KC_ACCOUNT" >/dev/null 2>&1; then
  echo "Saving your tunnel runtime API key to the macOS Keychain (input hidden)."
  read -rs "KEY?Runtime API key: "; echo
  [[ -n "$KEY" ]] || { echo "No key entered."; exit 1; }
  [[ "$KEY" =~ '^[A-Za-z0-9_-]+$' ]] || { echo "Unexpected characters in key."; exit 1; }
  # Feed the command through stdin (security -i) so the key never appears in the process list.
  print -r -- "add-generic-password -U -s $KC_SERVICE -a $KC_ACCOUNT -w $KEY" | security -i >/dev/null
  unset KEY
fi

if [[ ! -s "$STATE/tunnel_id" ]]; then
  read -r "TID?Tunnel ID (tunnel_...): "
  [[ "$TID" == tunnel_* ]] || { echo "That doesn't look like a tunnel ID."; exit 1; }
  print -r -- "$TID" > "$STATE/tunnel_id"; chmod 600 "$STATE/tunnel_id"
fi

PORT=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('http',{}).get('port',18765))" "$STATE/config.json" 2>/dev/null || echo 18765)

export CONTROL_PLANE_API_KEY="$(security find-generic-password -s "$KC_SERVICE" -a "$KC_ACCOUNT" -w)"
export CONTROL_PLANE_TUNNEL_ID="$(cat "$STATE/tunnel_id")"
export MCP_SERVER_URL="http://127.0.0.1:$PORT/mcp"
export MCP_OAUTH_DISCOVERY=disabled
export MCP_EXTRA_HEADERS="X-LocalBridge-Token: file:$STATE/http_token"
export HEALTH_LISTEN_ADDR="127.0.0.1:18766"

nohup tunnel-client run --log.level=info >"$LOG" 2>&1 </dev/null &
echo $! > "$PIDFILE"
disown
unset CONTROL_PLANE_API_KEY
echo "Tunnel started (pid $(cat "$PIDFILE")) -> $MCP_SERVER_URL"
echo "Log: $LOG    Health: http://127.0.0.1:18766/readyz"
