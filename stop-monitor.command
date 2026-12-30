#!/bin/zsh
# 停止網路監控服務（LaunchAgent 或 Terminal 啟動的 server.js，任何埠皆可）
LABEL="com.joseph.net-monitor"
DIR="$(cd "$(dirname "$0")" && pwd)"
TARGET="$DIR/server.js"

# 先嘗試停止 LaunchAgent（若存在）
/bin/launchctl kill SIGTERM "gui/$(id -u)/$LABEL" 2>/dev/null

# 依專案路徑精準結束 server.js（不受埠號影響）
/usr/bin/pkill -f "$TARGET" 2>/dev/null
for _ in {1..10}; do
  /usr/bin/pgrep -f "$TARGET" >/dev/null 2>&1 || break
  /bin/sleep 0.5
done

if /usr/bin/pgrep -f "$TARGET" >/dev/null 2>&1; then
  echo "停止失敗，請稍後再試或檢查活動監視器。"
  exit 1
fi

echo "網路監控服務已停止。"
