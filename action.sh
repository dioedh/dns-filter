#!/system/bin/sh
# DNS Filter - 面具「操作」按钮入口
# 作用：按需启动本地面板，然后用浏览器打开

MODDIR=${0%/*}
DATA=/data/adb/dns-filter
PORT=8099
# busybox 位置因 Magisk / KernelSU / Magisk alpha 而不同，逐个探测
BB=""
for c in /debug_ramdisk/.magisk/busybox/busybox /data/adb/magisk/busybox /data/adb/ksu/bin/busybox /system/bin/busybox; do
  [ -x "$c" ] && BB=$c && break
done
[ -z "$BB" ] && BB=busybox
LOG=$DATA/log/dns-filter.log
RUN=$DATA/run

mkdir -p "$RUN" "$DATA/log"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S') [action] $*" >> "$LOG"; }

log "用户点击操作按钮"

# 兜底清旧版遗留的 webroot（KSU/APatch 见到它就生成跑不起来的乱码 WebUI 入口）
if [ -e "$MODDIR/webroot" ]; then
  rm -rf "$MODDIR/webroot"
  log "已清除旧版遗留的 webroot"
fi

# 面板是否已在服务：优先按 pid，其次按端口探测（pid 记录可能因重启失准）
probe_panel() {
  CODE=$(curl -s -m 2 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/index.html" 2>/dev/null)
  [ "$CODE" = "200" ]
}

PID=$(cat "$RUN/httpd.pid" 2>/dev/null)
# pid 号可能已被系统回收给别的进程，必须确认它确实是 httpd 才认
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && grep -qa httpd "/proc/$PID/cmdline" 2>/dev/null && probe_panel; then
  echo "面板已在运行：http://127.0.0.1:$PORT/"
elif probe_panel; then
  # 端口上已是本模块面板，找回 pid 复用
  RPID=$(netstat -lntp 2>/dev/null | grep ":$PORT " | grep -v TIME_WAIT | sed -n 's/.* \([0-9]\{1,\}\)\/.*/\1/p' | head -n1)
  [ -n "$RPID" ] && echo "$RPID" > "$RUN/httpd.pid"
  echo "面板已在运行：http://127.0.0.1:$PORT/"
else
  # 端口有监听但页面不响应：若是本模块自己的 httpd 僵死，杀掉重起；否则让路
  HOLDER=""
  for p in $(pidof busybox 2>/dev/null) $(pidof httpd 2>/dev/null); do
    C=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)
    case "$C" in *httpd*"$PORT"*) HOLDER=$p ;; esac
  done
  if [ -n "$HOLDER" ]; then
    log "旧面板无响应 pid=$HOLDER，强制重启"
    kill -9 "$HOLDER" 2>/dev/null
    kill -9 "$(cat "$RUN/httpd.pid" 2>/dev/null)" 2>/dev/null
    sleep 1
  elif netstat -lnt 2>/dev/null | grep -q ":$PORT "; then
    echo "端口 $PORT 已被其它程序占用，面板无法启动"
    log "端口被占用"
    exit 1
  fi
  # 清掉可能残留的 pid 记录，避免下次误判
  rm -f "$RUN/httpd.pid"
  $BB httpd -p 127.0.0.1:$PORT -h "$MODDIR/panel" >/dev/null 2>&1 &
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
# 按 cmdline 逐个 kill 旧实例（toybox 的 pkill -f 在本机匹配不到，故用 pgrep 循环）
for p in $(pgrep -f "panel-ttl.sh" 2>/dev/null); do
  [ "$p" = "$$" ] || kill -9 "$p" 2>/dev/null
done
sleep 1
setsid sh "$MODDIR/bin/panel-ttl.sh" 7200 >/dev/null 2>&1 &

: > "$RUN/httpd.active" 2>/dev/null
am start -a android.intent.action.VIEW -d "http://127.0.0.1:$PORT/?v=$(date +%s)" >/dev/null 2>&1
echo "已在浏览器中打开面板"
