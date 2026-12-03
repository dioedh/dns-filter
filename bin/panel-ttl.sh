#!/system/bin/sh
# Delete& DNS Filter - 面板 TTL 看护
# 用法：panel-ttl.sh [秒]  默认 7200
DATA=/data/adb/dns-filter
RUN=$DATA/run
LOG=$DATA/log/dns-filter.log
TTL=${1:-7200}

sleep "$TTL"

PID=$(cat "$RUN/httpd.pid" 2>/dev/null)
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
  kill "$PID" 2>/dev/null
  echo "$(date '+%Y-%m-%d %H:%M:%S') [action] 面板 TTL 到期，已关闭 pid=$PID" >> "$LOG"
fi
rm -f "$RUN/httpd.pid" "$RUN/ttl.pid"
