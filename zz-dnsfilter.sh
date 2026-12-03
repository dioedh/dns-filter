#!/system/bin/sh
# dns-filter 兜底守护 v2
# 职责：仅在模块自身看门狗不在时兜底拉起 service.sh，并维护 iptables 兜底规则。
# 不再直接启动或 kill mosdns：单实例、自愈、fail-open 全由模块 service.sh 负责，
# 旧版「多实例就 kill -9 全部重建」会与模块看门狗互杀，形成重启循环（已废弃）。
# 链路：UDP53 -> mosdns5353(广告拦截) -> gdirect 15353(干净解析)
#       TCP53 -> gdirect 15353（OUTPUT 兜底）
sleep 25
DATA=/data/adb/dns-filter
MOD=/data/adb/modules/dns-filter
LOG=$DATA/log/guard.log

log() {
  [ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt 262144 ] && mv -f "$LOG" "$LOG.1"
  echo "$(date '+%m-%d %H:%M:%S') $*" >> "$LOG"
}

while true; do
  # 模块未装 / 被禁用 / 无主脚本：不干预
  if [ ! -x "$MOD/bin/mosdns" ] || [ -f "$MOD/disable" ] || [ ! -f "$MOD/service.sh" ]; then
    sleep 30
    continue
  fi

  # 模块看门狗健在：全部交给它，本脚本只做规则兜底
  # 启动窗口内 watchdog.pid 还没写，靠启动锁判断"正在启动"，别插一脚造成双实例
  W=$(cat "$DATA/run/watchdog.pid" 2>/dev/null)
  LOCK_ALIVE=0
  if [ -d "$DATA/run/start.lockd" ]; then
    NOW=$(date +%s); LMT=$(stat -c %Y "$DATA/run/start.lockd" 2>/dev/null)
    [ -n "$LMT" ] && [ $((NOW - LMT)) -lt 60 ] && LOCK_ALIVE=1
  fi
  if [ "$LOCK_ALIVE" = "1" ] || { [ -n "$W" ] && kill -0 "$W" 2>/dev/null; }; then
    :
  else
    log "看门狗不在且无启动锁，拉起模块 service.sh"
    setsid sh "$MOD/service.sh" >/dev/null 2>&1 &
    sleep 12
  fi

  # 日志限容：超 512K 保留尾部 256K
  for lf in "$DATA/log/dns-filter.log" "$DATA/log/mosdns.out"; do
    if [ -f "$lf" ] && [ "$(wc -c < "$lf" 2>/dev/null || echo 0)" -gt 524288 ]; then
      tail -c 262144 "$lf" > "$lf.tmp" && mv -f "$lf.tmp" "$lf"
    fi
  done

  # 规则一律由模块自己插（含 owner 注释，fail-open 才摘得掉）。
  # 本脚本不再碰 iptables，避免抢占规则所有权导致模块认为「已有别家劫持」。
  sleep 10
done
