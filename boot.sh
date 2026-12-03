#!/system/bin/sh
# Delete& DNS Filter - 开机自启入口
# 由 Magisk 在 late_start 阶段执行（安装到 /data/adb/service.d/）。
# 只负责把模块 service.sh 拉起来，自己立刻返回，不常驻。

MODDIR=/data/adb/modules/dns-filter
DATA=/data/adb/dns-filter

# 模块被禁用或已卸载时什么都不做
[ -f "$MODDIR/service.sh" ] || exit 0
[ -f "$MODDIR/disable" ] && exit 0

# 等存储与网络栈就绪（service.sh 内部还会继续等网）
sleep 3

# 已有看门狗在跑就不再起第二份
OLD=$(cat "$DATA/run/watchdog.pid" 2>/dev/null)
if [ -n "$OLD" ] && kill -0 "$OLD" 2>/dev/null; then
  exit 0
fi

# 本模块 mosdns 已在跑（直接扫进程，比 netstat 可靠）
for p in $(pidof mosdns 2>/dev/null); do
  C=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)
  case "$C" in
    *dns-filter/bin/mosdns*) exit 0 ;;
  esac
done

# 还有 service.sh 主循环在跑也不重复起
for d in /proc/[0-9]*; do
  C=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null) || continue
  case "$C" in
    *dns-filter/service.sh*) exit 0 ;;
  esac
done

setsid sh "$MODDIR/service.sh" >/dev/null 2>&1 &
exit 0
