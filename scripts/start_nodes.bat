@echo off
REM start_nodes.bat — Launch 5 DKG node daemons in separate windows (Windows)
REM
REM Usage: scripts\start_nodes.bat
REM
REM Each node opens in its own Command Prompt window so you can watch it live.
REM Close those windows to stop the nodes.

cd /d "%~dp0\.."

if not exist logs mkdir logs

echo Starting 5 DKG node daemons in separate windows...

start "Node 0" cmd /k "node node\node.js 0 deployments.json"
start "Node 1" cmd /k "node node\node.js 1 deployments.json"
start "Node 2" cmd /k "node node\node.js 2 deployments.json"
start "Node 3" cmd /k "node node\node.js 3 deployments.json"
start "Node 4" cmd /k "node node\node.js 4 deployments.json"

echo.
echo All 5 node windows launched.
echo Each window shows real-time logs for that node.
echo Close the windows to stop the nodes.
echo.
echo Next step: run the orchestrator:
echo   npx hardhat run scripts\request_transfer.js --network localhost
