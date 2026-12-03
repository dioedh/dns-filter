#!/system/bin/sh
# Delete& DNS Filter - 卸载清理
# 只清本模块自建的链/表，绝不碰其它模块规则

DATA=/data/adb/dns-filter

# 移除开机自启入口
rm -f /data/adb/service.d/dns-filter-boot.sh 2>/dev/null
rm -f /data/adb/service.d/zz-dnsfilter.sh 2>/dev/null

for f in "$DATA/run/mosdns.pid" "$DATA/run/watchdog.pid" "$DATA/run/httpd.pid" "$DATA/run/ttl.pid"; do
  if [ -f "$f" ]; then
    PID=$(cat "$f" 2>/dev/null)
    [ -n "$PID" ] && kill "$PID" 2>/dev/null
    rm -f "$f"
  fi
done

# nft 后端
nft delete table inet dnsfilter 2>/dev/null
nft delete table inet dnsfilter_f 2>/dev/null

# iptables 后端：先摘跳转，再清链，最后删链
if command -v iptables >/dev/null 2>&1; then
  iptables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER 2>/dev/null
  iptables -t nat -F DNSFILTER 2>/dev/null
  iptables -t nat -X DNSFILTER 2>/dev/null
  iptables -t filter -D OUTPUT -j DNSFILTER_F 2>/dev/null
  iptables -t filter -F DNSFILTER_F 2>/dev/null
  iptables -t filter -X DNSFILTER_F 2>/dev/null

  # 清掉插在别家链里的自有规则（只删自己的，不动别家）
  for ch in $(iptables -t nat -S 2>/dev/null | sed -n 's/^-N \([^ ]\{1,\}\)$/\1/p'); do
    while iptables -t nat -C "$ch" -p udp --dport 53 -j REDIRECT --to-ports 5353 >/dev/null 2>&1; do
      iptables -t nat -D "$ch" -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null || break
    done
    while iptables -t nat -C "$ch" -p tcp --dport 53 -j RETURN >/dev/null 2>&1; do
      iptables -t nat -D "$ch" -p tcp --dport 53 -j RETURN 2>/dev/null || break
    done
  done
fi
if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER6 2>/dev/null
  ip6tables -t nat -F DNSFILTER6 2>/dev/null
  ip6tables -t nat -X DNSFILTER6 2>/dev/null
fi

# 清运行时，保留配置与规则（重装可续用）
rm -f "$DATA/run/"*.pid "$DATA/run/"*.lock "$DATA/run/job-"*.json 2>/dev/null
rm -rf "$DATA/run/blob" 2>/dev/null
rm -f "$DATA/log/dns-filter.log" "$DATA/log/dns-filter.log.1" 2>/dev/null
