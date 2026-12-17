#!/system/bin/sh
# 功能验收：每行「名称|OK|说明」或「名称|FAIL|说明」，退出码 0 = 全部通过
# 骨架 tools/verify.ps1 以 root 推送执行，环境已注入 MODDIR
MODDIR=${MODDIR:-/data/adb/modules/dns-filter}
DATA=/data/adb/dns-filter
STATE=$DATA/run/state.json
FAILED=0

BB=/debug_ramdisk/.magisk/busybox/busybox
[ -x "$BB" ] || BB=/data/adb/magisk/busybox
[ -x "$BB" ] || BB=/data/adb/ksu/bin/busybox
[ -x "$BB" ] || BB=/system/bin/busybox
[ -x "$BB" ] || BB=busybox

WP=$(cat "$DATA/run/watchdog.pid" 2>/dev/null)
if [ -n "$WP" ] && kill -0 "$WP" 2>/dev/null; then
  echo "守护进程|OK|watchdog 存活 pid=$WP"
else
  echo "守护进程|FAIL|watchdog.pid 无存活进程（读得 [$WP]）"; FAILED=1
fi

MP=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
if [ -n "$MP" ] && kill -0 "$MP" 2>/dev/null; then
  echo "mosdns进程|OK|mosdns 存活 pid=$MP"
else
  echo "mosdns进程|FAIL|mosdns.pid 无存活进程（读得 [$MP]）"; FAILED=1
fi

if ss -lun 2>/dev/null | grep -q '127.0.0.1:15533'; then
  echo "监听端口|OK|127.0.0.1:15533 在监听"
else
  echo "监听端口|FAIL|15533 未监听"; FAILED=1
fi

# 劫持必须落在「链内第一条 53 跳转」的位置：netd 会把 mark-DNAT（--mark 0x100 → 网关、
# --mark 0x400 → 运营商）下在链头，本模块规则若排在它之后就永不命中，
# App 的 DNS 全被绕过、过滤只是假生效（v1.3.9 设备实测）。
H=0; HLACK=''; TCPBAD=''
TCPALIVE=0
ss -ltn 2>/dev/null | grep -q '127.0.0.1:15533' && TCPALIVE=1
for C in $(iptables -t nat -S 2>/dev/null | sed -n 's/^-N \([^ ]\{1,\}\)$/\1/p'); do
  LN=$(iptables -t nat -S "$C" 2>/dev/null | awk '/-p udp -m udp --dport 53 / && /to-ports 15533/ {print NR; exit}')
  [ -n "$LN" ] || continue
  BD=$(iptables -t nat -S "$C" 2>/dev/null | awk '/--dport 53 / && /-j (DNAT|REDIRECT)/ && !/15533/ {print NR; exit}')
  if [ -z "$BD" ] || [ "$LN" -le "$BD" ]; then
    H=$((H + 1))
  else
    HLACK="$HLACK $C"
  fi
  # TCP 一致性：mosdns 没在 15533 开 TCP 时，链内不得留 tcp 53→15533，
  # 否则 TCP DNS 会打到没有监听的门上（实测 pid 11770 只有 UDP）
  if [ "$TCPALIVE" = "0" ] && iptables -t nat -S "$C" 2>/dev/null | grep -q -- '-p tcp -m tcp --dport 53 -j REDIRECT --to-ports 15533'; then
    TCPBAD="$TCPBAD $C"
  fi
done
if [ "${H:-0}" -ge 1 ] && [ -z "$HLACK" ] && [ -z "$TCPBAD" ]; then
  echo "劫持规则|OK|$H 条链的 53 首跳即 15533（链头优先；TCP 监听=$TCPALIVE，未开时不劫 tcp）"
else
  echo "劫持规则|FAIL|链头优先 $H 条；被抢占:$HLACK；TCP 不一致:$TCPBAD"; FAILED=1
fi

# 拦截必须用非 root 查询：root 直查命中 OUTPUT 的 -o lo 白名单，会被放行
R=$(su 2000 -c "$BB nslookup doubleclick.net" 2>&1)
case "$R" in
  *"can't resolve"*|*198.18.*|*0.0.0.0*)
    echo "拦截生效|OK|doubleclick.net 返回拦截结果" ;;
  *)
    echo "拦截生效|FAIL|doubleclick.net 未被拦截: $(echo "$R" | tr '\n' ' ')"; FAILED=1 ;;
esac

R2=$(su 2000 -c "$BB nslookup baidu.com" 2>&1)
case "$R2" in
  *"can't resolve"*|*198.18.*|*0.0.0.0*)
    echo "正常放行|FAIL|baidu.com 被错误拦截"; FAILED=1 ;;
  *Name:*)
    echo "正常放行|OK|baidu.com 正常解析" ;;
  *)
    echo "正常放行|FAIL|baidu.com 解析异常: $(echo "$R2" | tr '\n' ' ')"; FAILED=1 ;;
esac

PRR=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -c 'DNSFILTER_PEER')
if [ "${PRR:-0}" -ge 1 ] || [ -s "$DATA/run/upstream.peers.applied" ]; then
  echo "防自环放行|OK|OUTPUT 含 $PRR 条上游地址 RETURN（记录 $(wc -l < "$DATA/run/upstream.peers.applied" 2>/dev/null || echo 0) 条）"
else
  echo "防自环放行|FAIL|未找到发往上游地址的 RETURN，mosdns 出站会被劫回自身"; FAILED=1
fi

# 串联模式没有自建链；自建链在场时，链内必须先排除上游地址再重定向，
# 这样即使跳转被别家模块挪到 PEER 之前，mosdns 自己的出站查询也不会被劫回 15533
if iptables -t nat -S DNSFILTER >/dev/null 2>&1; then
  PL=$(wc -l < "$DATA/run/upstream.peers.list" 2>/dev/null || echo 0)
  CL=$(iptables -t nat -S DNSFILTER 2>/dev/null | grep -c -- '--dport 53 -j RETURN')
  if [ "${CL:-0}" -ge "${PL:-1}" ]; then
    echo "链内上游放行|OK|DNSFILTER 链内 $CL 条上游 RETURN（上游 $PL 个）"
  else
    echo "链内上游放行|FAIL|DNSFILTER 链内上游 RETURN 只有 $CL 条，少于上游数 $PL"; FAILED=1
  fi
else
  echo "链内上游放行|OK|当前为串联模式，无自建链"
fi

# 每一条可串联的 dnat 链（WiFi 的 sla_wlan0_dns_dnat、移动数据的 sla_lte_dns_dnat）
# 都必须挂 15533：只挂一条时另一种网络下的查询根本不进 mosdns，拦截等于没开
CHAIN_LIST=$(iptables -t nat -S 2>/dev/null | grep 'dport 53' \
  | grep -E '\-j (REDIRECT|DNAT)' | grep -v 'DNSFILTER' \
  | grep -v -- '--to-ports 15533' | grep -v '^-A OUTPUT ' \
  | sed -n 's/^-A \([^ ]\{1,\}\) .*/\1/p' | sort -u)
if [ -n "$CHAIN_LIST" ]; then
  MISS=''
  CNT=0
  for C in $CHAIN_LIST; do
    CNT=$((CNT + 1))
    LN=$(iptables -t nat -S "$C" 2>/dev/null | awk '/-p udp -m udp --dport 53 / && /to-ports 15533/ {print NR; exit}')
    [ -n "$LN" ] || { MISS="$MISS $C"; continue; }
    BD=$(iptables -t nat -S "$C" 2>/dev/null | awk '/--dport 53 / && /-j (DNAT|REDIRECT)/ && !/15533/ {print NR; exit}')
    if [ -n "$BD" ] && [ "$LN" -gt "$BD" ]; then MISS="$MISS $C"; fi
  done
  if [ -z "$MISS" ]; then
    echo "多链接管|OK|$CNT 条可串联链的 53 首跳都是 15533（链头优先）"
  else
    echo "多链接管|FAIL|这些链未在链头挂 15533:$MISS"; FAILED=1
  fi
else
  echo "多链接管|OK|当前无别家可串联链，走自建链"
fi

MG=$(grep -c 'mem_guard_loop' "$MODDIR/service.sh" 2>/dev/null)
MG2=$(grep -c '262144' "$MODDIR/service.sh" 2>/dev/null)
if [ "${MG:-0}" -ge 1 ] && [ "${MG2:-0}" -ge 1 ]; then
  echo "内存守护|OK|含 1 秒独立守护 + 256MB RSS 阈值"
else
  echo "内存守护|FAIL|缺少 1 秒独立守护或 256MB 阈值"; FAILED=1
fi

# DoH 上游：必须全部走 https(443) IP 直连，不允许明文 udp/tcp 53 上游，
# 也不允许 bootstrap——bootstrap 只能走明文 53，而 53 正被本模块劫持（自环源，实测到 5.4GB）
CFGU=$DATA/run/config.runtime.yaml
if [ -f "$CFGU" ]; then
  DOHN=$(grep 'addr: "' "$CFGU" 2>/dev/null | grep -c 'https://')
  PLAINN=$(grep 'addr: "' "$CFGU" 2>/dev/null | grep -cE 'udp://|tcp://')
  BOOTN=$(grep -c 'bootstrap:' "$CFGU" 2>/dev/null)
  case "$BOOTN" in ''|*[!0-9]*) BOOTN=0 ;; esac
  if [ "${DOHN:-0}" -ge 1 ] && [ "${PLAINN:-0}" -eq 0 ] && [ "${BOOTN:-0}" -eq 0 ]; then
    echo "DoH 上游|OK|$DOHN 条 https IP 直连上游，0 条明文 53、0 条 bootstrap"
  else
    echo "DoH 上游|FAIL|https $DOHN 条、明文 53 $PLAINN 条、bootstrap $BOOTN 条"; FAILED=1
  fi
else
  echo "DoH 上游|FAIL|缺少 $CFGU"; FAILED=1
fi

# 证书目录：mosdns 静态编译，默认读 /etc/ssl/certs（Android 无此路径），
# 不指系统证书目录则所有 DoH 上游都会 x509 失败
if [ -n "$MP" ] && tr '\0' '\n' < "/proc/$MP/environ" 2>/dev/null | grep -q 'SSL_CERT_DIR=/system/etc/security/cacerts'; then
  echo "证书目录|OK|mosdns 已加载系统证书目录"
elif [ -f "$CFGU" ] && grep -q 'insecure_skip_verify: true' "$CFGU" 2>/dev/null; then
  echo "证书目录|OK|已按开关跳过证书校验"
else
  echo "证书目录|FAIL|mosdns 未加载系统证书目录"; FAILED=1
fi

if grep -q '"hijack":1' "$STATE" 2>/dev/null; then
  echo "运行状态|OK|state.json hijack=1"
else
  echo "运行状态|FAIL|state.json 未显示劫持开启"; FAILED=1
fi

exit $FAILED
