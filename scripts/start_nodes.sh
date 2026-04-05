#!/usr/bin/env bash
# start_nodes.sh — Launch all 5 DKG node daemons in the background.
# Each node gets its own log file: logs/node-N.log
#
# Usage:
#   bash scripts/start_nodes.sh
#
# Stop all nodes:
#   bash scripts/stop_nodes.sh

set -e
cd "$(dirname "$0")/.."   # always run from project root

mkdir -p logs

echo "Starting 5 DKG node daemons..."

for i in 0 1 2 3 4; do
  LOG="logs/node-${i}.log"
  node node/node.js $i deployments.json > "$LOG" 2>&1 &
  PID=$!
  echo "  Node $i  PID=$PID  log=$LOG"
  echo $PID >> logs/pids.txt
done

echo ""
echo "All nodes started. Tail logs with:"
echo "  tail -f logs/node-0.log logs/node-1.log logs/node-2.log logs/node-3.log logs/node-4.log"
echo ""
echo "Stop all nodes with:"
echo "  bash scripts/stop_nodes.sh"
