#!/system/bin/sh
# DNS Filter - 面板 TTL 看护（单例）
# 用法：panel-ttl.sh [秒]  默认 7200
DATA=/data/adb/dns-filter
RUN=$DATA/run
LOG=$DATA/log/dns-filter.log
TTL=${1:-7200}

# 单例：已有一个在跑就直接退出，避免重复点击 action.sh 堆出多个空等进程
OLD=$(cat "$RUN/ttl.pid" 2>/dev/null)
if [ -n "$OLD" ] && [ "$OLD" != "$$" ] && kill -0 "$OLD" 2>/dev/null && grep -qa "panel-ttl" "/proc/$OLD/cmdline" 2>/dev/null; then
  exit 0
fi
echo $$ > "$RUN/ttl.pid"
START=$(date +%s)
: > "$RUN/httpd.active" 2>/dev/null

# 按“空闲”计时：面板每次被访问都会刷新 httpd.active，正在用就不会被关
while :; do
  sleep 60
  A=$(stat -c %Y "$RUN/httpd.active" 2>/dev/null || echo 0)
  [ "$A" = "0" ] && A=$START
  N=$(date +%s)
  [ $((N - A)) -ge "$TTL" ] && break
done

PID=$(cat "$RUN/httpd.pid" 2>/dev/null)
# pid 文件可能过期或指向已被回收的号（手动起 httpd、上次异常退出都会留下脏值），
# 到期前以真实监听进程为准，避免关错进程或面板永远不关
if [ -z "$PID" ] || ! kill -0 "$PID" 2>/dev/null || ! grep -qa httpd "/proc/$PID/cmdline" 2>/dev/null; then
  RP=$(pgrep -f "httpd -p 127.0.0.1:8099" 2>/dev/null | head -1)
  if [ -n "$RP" ]; then
    PID=$RP
    echo "$PID" > "$RUN/httpd.pid"
  else
    PID=""
  fi
fi
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
  kill "$PID" 2>/dev/null
  echo "$(date '+%Y-%m-%d %H:%M:%S') [action] 面板 TTL 到期，已关闭 pid=$PID" >> "$LOG"
fi
rm -f "$RUN/httpd.pid" "$RUN/ttl.pid" "$RUN/httpd.token"
