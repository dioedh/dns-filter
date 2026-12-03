#!/system/bin/sh
# Delete& DNS Filter - 面具「操作」按钮入口
# 作用：按需启动本地面板，然后用浏览器打开

MODDIR=${0%/*}
DATA=/data/adb/dns-filter
PORT=8099
BB=/data/adb/magisk/busybox
[ -x "$BB" ] || BB=busybox
LOG=$DATA/log/dns-filter.log
RUN=$DATA/run

mkdir -p "$RUN" "$DATA/log"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') [action] $*" >> "$LOG"; }

log "用户点击操作按钮"

# 面板是否已在服务：优先按 pid，其次按端口探测（pid 记录可能因重启失准）
probe_panel() {
  CODE=$(curl -s -m 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/index.html" 2>/dev/null)
  [ "$CODE" = "200" ]
}

PID=$(cat "$RUN/httpd.pid" 2>/dev/null)
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
  echo "面板已在运行：http://127.0.0.1:$PORT/"
elif probe_panel; then
  # 端口上已是本模块面板，找回 pid 复用
  RPID=$(netstat -lntp 2>/dev/null | grep ":$PORT " | grep -v TIME_WAIT | sed -n 's/.* \([0-9]\{1,\}\)\/.*/\1/p' | head -n1)
  [ -n "$RPID" ] && echo "$RPID" > "$RUN/httpd.pid"
  echo "面板已在运行：http://127.0.0.1:$PORT/"
else
  # 端口被别的程序占用则放弃
  if netstat -lnt 2>/dev/null | grep -q ":$PORT "; then
    echo "端口 $PORT 已被其它程序占用，面板无法启动"
    log "端口被占用"
    exit 1
  fi
  $BB httpd -p 127.0.0.1:$PORT -h "$MODDIR/webroot" >/dev/null 2>&1 &
  echo $! > "$RUN/httpd.pid"
  sleep 1
  if probe_panel; then
    echo "面板已启动：http://127.0.0.1:$PORT/  (pid=$(cat "$RUN/httpd.pid" 2>/dev/null))"
    log "httpd 启动 pid=$(cat "$RUN/httpd.pid" 2>/dev/null)"
  else
    echo "面板启动失败，请查看日志"
    log "httpd 启动失败"
    exit 1
  fi
fi

# TTL 看护：2 小时无操作自动关闭，避免常驻
OLD=$(cat "$RUN/ttl.pid" 2>/dev/null)
[ -n "$OLD" ] && kill "$OLD" 2>/dev/null
nohup sh "$MODDIR/bin/panel-ttl.sh" 7200 >/dev/null 2>&1 &
echo $! > "$RUN/ttl.pid"

am start -a android.intent.action.VIEW -d "http://127.0.0.1:$PORT/" >/dev/null 2>&1
echo "已在浏览器中打开面板"
