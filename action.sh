#!/system/bin/sh
umask 022   # 面板进程也按 umask 定权限，不靠调用方（§21.1）
# DNS Filter - 面具「操作」按钮入口
# 作用：按需启动本地面板，然后用浏览器打开

: "${MODDIR:=${0%/*}}"
# 以相对路径/软链被调用时 ${0%/*} 得不到模块目录，回退到固定安装路径
[ -d "$MODDIR/panel" ] || MODDIR=/data/adb/modules/dns-filter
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

# 面板地址只在这一处拼：令牌必须进地址，缺了它接口一律 403。
# 已经在跑的面板也读同一个令牌文件，令牌丢了就地补一个（CGI 每次请求现读文件）。
panel_url() {
  TOKEN=$(cat "$RUN/httpd.token" 2>/dev/null)
  if [ -z "$TOKEN" ]; then
    TOKEN=$($BB tr -dc 'a-z0-9' < /dev/urandom 2>/dev/null | $BB head -c 24)
    [ -n "$TOKEN" ] || TOKEN=$(date +%s)
    printf '%s' "$TOKEN" > "$RUN/httpd.token"
    chmod 600 "$RUN/httpd.token" 2>/dev/null
  fi
  echo "http://127.0.0.1:$PORT/?t=$TOKEN&v=$(date +%s)"
}

PID=$(cat "$RUN/httpd.pid" 2>/dev/null)
# pid 号可能已被系统回收给别的进程，必须确认它确实是 httpd 才认
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && grep -qa httpd "/proc/$PID/cmdline" 2>/dev/null && probe_panel; then
  echo "面板已在运行：$(panel_url)"
elif probe_panel; then
  # 端口上已是本模块面板，找回 pid 复用
  RPID=$(netstat -lntp 2>/dev/null | grep ":$PORT " | grep -v TIME_WAIT | sed -n 's/.* \([0-9]\{1,\}\)\/.*/\1/p' | head -n1)
  [ -n "$RPID" ] && echo "$RPID" > "$RUN/httpd.pid"
  echo "面板已在运行：$(panel_url)"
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
  elif netstat -lnt 2>/dev/null | grep ":$PORT " | grep -qv TIME_WAIT; then
    # toybox netstat -l 会把 TIME_WAIT 也列进来，必须排除，否则刚关过面板就误报占用
    echo "端口 $PORT 已被其它程序占用，面板无法启动"
    log "端口被占用"
    exit 1
  fi
  # 清掉可能残留的 pid 记录，避免下次误判
  rm -f "$RUN/httpd.pid"
  # 面板令牌：每次开面板现生成，写在 0700 的 run 目录里（同机 App 读不到）。
  # 没有它时，同机任意 App 连 127.0.0.1:8099 就能读订阅链接、规则和日志。
  rm -f "$RUN/httpd.token"   # 由 panel_url 统一生成，单一真源
  # 必须 setsid 脱离当前会话：action.sh 退出后 SIGHUP 会带走普通后台子进程
  setsid $BB httpd -p 127.0.0.1:$PORT -h "$MODDIR/panel" >/dev/null 2>&1 &
  # 注意：busybox httpd 会 daemonize，$! 拿到的是立即退出的父进程，不能当 pid 用
  i=0; OK=0
  while [ $i -lt 10 ]; do
    sleep 0.5
    if probe_panel; then OK=1; break; fi
    i=$((i+1))
  done
  if [ "$OK" = "1" ]; then
    # 从端口反查真实监听进程，回写 pid 文件，供 TTL 守护精确关闭
    RPID=$(netstat -lntp 2>/dev/null | grep ":$PORT " | grep -v TIME_WAIT | sed -n 's/.* \([0-9]\{1,\}\)\/.*/\1/p' | head -n1)
    [ -n "$RPID" ] && echo "$RPID" > "$RUN/httpd.pid"
    echo "面板已启动：$(panel_url)  (pid=$(cat "$RUN/httpd.pid" 2>/dev/null))"
    echo "（地址里的 ?t= 是面板令牌，缺了它接口一律 403；别把这条链接发给别人）"
    log "httpd 启动 pid=$(cat "$RUN/httpd.pid" 2>/dev/null)"
  else
    echo "面板启动失败，请查看日志"
    log "httpd 启动失败（等待 $i 次探测后仍不可达）"
    for p in $(pidof busybox 2>/dev/null) $(pidof httpd 2>/dev/null); do
      C=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)
      case "$C" in *httpd*"$PORT"*) kill -9 "$p" 2>/dev/null ;; esac
    done
    rm -f "$RUN/httpd.pid"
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
am start -a android.intent.action.VIEW -d "$(panel_url)" >/dev/null 2>&1
echo "已在浏览器中打开面板"
