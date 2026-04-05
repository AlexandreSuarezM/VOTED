#!/usr/bin/env bash
# stop_nodes.sh — Kill all node daemons started by start_nodes.sh
cd "$(dirname "$0")/.."

if [ ! -f logs/pids.txt ]; then
  echo "No PIDs file found. Nodes may not be running."
  exit 0
fi

echo "Stopping DKG node daemons..."
while read PID; do
  if kill "$PID" 2>/dev/null; then
    echo "  Killed PID $PID"
  fi
done < logs/pids.txt

rm -f logs/pids.txt
echo "Done."
