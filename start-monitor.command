#!/bin/zsh
# 啟動網路監控服務並自動開啟網頁
# 用法：start-monitor.command [port]（預設 7788）
# 亦可由 NetMonitorLauncher.app 透過 netmon://start?port=xxxx 呼叫
DIR="$(cd "$(dirname "$0")" && pwd)"
HOST="127.0.0.1"
PORT="${1:-7788}"

if ! [[ "$PORT" =~ '^[0-9]+$' ]] || (( PORT < 1024 || PORT > 65535 )); then
  PORT=7788
fi
URL="http://$HOST:$PORT"

dialog() {
  /usr/bin/osascript -e "display dialog \"$1\" buttons {\"${2:-好}\"} default button \"${2:-好}\" with icon ${3:-note}" >/dev/null 2>&1
}

# 服務已在該埠執行（且確實是本服務）→ 直接開網頁
if /usr/bin/curl -s --max-time 1 "$URL/api/snapshot" | /usr/bin/grep -q '"status"'; then
  /usr/bin/open "$URL"
  exit 0
fi

# 檢查 Node.js，缺少時提示並經確認後自動安裝
NODE_BIN="$(command -v node 2>/dev/null)"
if [[ -z "$NODE_BIN" ]]; then
  if ! /usr/bin/osascript -e 'display dialog "未偵測到 Node.js，需要安裝後才能啟動網路監控服務。\n\n是否立即自動安裝 Node.js？" buttons {"取消", "自動安裝"} default button "自動安裝" with icon caution' 2>/dev/null | /usr/bin/grep -q "自動安裝"; then
    exit 1
  fi
  if command -v brew >/dev/null 2>&1; then
    /bin/zsh -lc 'brew install node'
  else
    ARCH="$(uname -m)"
    if [[ "$ARCH" == "arm64" ]]; then PKGARCH="arm64"; else PKGARCH="x64"; fi
    BASE="https://nodejs.org/dist/latest-v22.x"
    PKG_NAME="$(/usr/bin/curl -fsSL "$BASE/" | /usr/bin/grep -o "node-v[0-9.]*-darwin-${PKGARCH}\.pkg" | /usr/bin/head -1)"
    if [[ -z "$PKG_NAME" ]]; then
      dialog "無法取得 Node.js 下載資訊，請手動安裝 Node.js 後再試。" "好" "stop"
      exit 1
    fi
    TMP_PKG="/tmp/$PKG_NAME"
    if ! /usr/bin/curl -fL -o "$TMP_PKG" "$BASE/$PKG_NAME"; then
      dialog "Node.js 下載失敗，請檢查網路連線後再試。" "好" "stop"
      exit 1
    fi
    /usr/bin/osascript -e "do shell script \"/usr/sbin/installer -pkg '$TMP_PKG' -target /\" with administrator privileges" >/dev/null 2>&1
  fi
  NODE_BIN="$(command -v node 2>/dev/null)"
  if [[ -z "$NODE_BIN" && -x /usr/local/bin/node ]]; then NODE_BIN="/usr/local/bin/node"; fi
  if [[ -z "$NODE_BIN" ]]; then
    dialog "Node.js 安裝失敗或未完成，請手動安裝後再試。" "好" "stop"
    exit 1
  fi
fi

# 檢查埠是否被其他程式占用
if /usr/bin/nc -z "$HOST" "$PORT" 2>/dev/null; then
  dialog "埠 $PORT 已被其他程式占用，請改用其他埠號。" "好" "stop"
  exit 1
fi

# 用 Terminal 啟動 node server.js
RUNNER="/tmp/net-monitor-start-${PORT}.command"
cat > "$RUNNER" <<EOF
#!/bin/zsh
cd '$DIR'
exec '$NODE_BIN' '$DIR/server.js' --port $PORT
EOF
chmod +x "$RUNNER"
/usr/bin/open -a Terminal "$RUNNER"

# 等待服務就緒（最多 15 秒）
READY=0
for _ in {1..30}; do
  /bin/sleep 0.5
  if /usr/bin/curl -s --max-time 1 "$URL/api/snapshot" | /usr/bin/grep -q '"status"'; then
    READY=1
    break
  fi
done
if (( ! READY )); then
  dialog "服務啟動逾時（埠 $PORT），請檢查 Terminal 視窗中的訊息。" "好" "stop"
  exit 1
fi

# 啟動完成後自動開啟網頁
/usr/bin/open "$URL"
