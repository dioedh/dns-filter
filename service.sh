#!/system/bin/sh
# DNS Filter - 启动与守护
# 要点：冲突只读探测 + 强制接管 53 入口；nft 优先/iptables 回退；串联时移除别家 53→1053 并把自身 53→15533 置于其位置

case "$0" in
  */*) MODDIR=$(cd "${0%/*}" 2>/dev/null && pwd);;
  *)   MODDIR=$(pwd);;
esac
[ -f "$MODDIR/service.sh" ] || MODDIR=/data/adb/modules/dns-filter
DATA=/data/adb/dns-filter
CONF_SRC=$DATA/config/config.yaml.tpl
CONF_RUN=$DATA/run/config.runtime.yaml
LOG=$DATA/log/dns-filter.log
STATE=$DATA/run/state.json
MAXLOG=2097152

mkdir -p "$DATA/run" "$DATA/log" "$DATA/rules"
chmod 700 "$DATA/run" 2>/dev/null

# ---------- 基础 ----------
log() {
  if [ -f "$LOG" ]; then
    SZ=$(stat -c %s "$LOG" 2>/dev/null)
    [ -n "$SZ" ] && [ "$SZ" -gt "$MAXLOG" ] && mv -f "$LOG" "$LOG.1"
  fi
  echo "$(date '+%Y-%m-%d %H:%M:%S') [${SELFPID:-$$}] $*" >> "$LOG"
}

load_switches() {
  HIJACK_ENABLE=1; ENABLE_V6_HIJACK=1; ENABLE_DOH_BLOCK=0
  ENABLE_QUERY_LOG=0; SUB_UPDATE_HOURS=6; FORCE_TAKEOVER=0; AUTO_TAKEOVER=1; CHAIN_UPSTREAM=0; CACHE_SIZE=65536
  SUB_AUTO_UPDATE=1; WL_ENABLE=1; BL_ENABLE=1
  _F="$DATA/config/switches.conf"
  [ -f "$_F" ] && . "$_F"
  # 开关默认值：只在键缺失时补默认（1=开）。
  # 用户显式写成 0 时必须尊重，不然每次启动强行改回 1，面板与手工配置等于无效。
  if [ -f "$_F" ]; then
    for _kv in HIJACK_ENABLE=1 AUTO_TAKEOVER=1; do
      _k=${_kv%%=*}; _v=${_kv#*=}
      grep -q "^$_k=" "$_F" 2>/dev/null || echo "$_k=$_v" >> "$_F"
    done
  fi
}

# ---------- 冲突探测（只读，绝不动别家） ----------
detect_dns_owner() {
  ss -lunp 2>/dev/null | grep -E '[:.]53[[:space:]]' | head -n 1 \
    | sed -n 's/.*users:((\"\([^\"]*\)\",pid=\([0-9]*\).*/\1 \2/p'
}

# 已有别家把 udp/53 重定向走（含子链），返回命中的规则行
detect_dns_hijack_conflict() {
  command -v iptables >/dev/null 2>&1 || return 0
  iptables -t nat -S 2>/dev/null | grep 'dport 53' \
    | grep -E '\-j (REDIRECT|DNAT)' | grep -v 'DNSFILTER' \
    | grep -v -- '--to-ports 15533' | head -n 1
}

# 别家把 53 转发到的端口（用于串联：先过我们的广告拦截，再交给它）
detect_chain_port() {
  command -v iptables >/dev/null 2>&1 || return 0
  iptables -t nat -S 2>/dev/null | grep 'dport 53' \
    | grep -v 'DNSFILTER' | grep -v -- '--to-ports 15533' \
    | grep -o -- '--to-ports [0-9]\{1,\}' \
    | head -n 1 | sed 's/.* //'
}

# 别家做 53 跳转所在的自定义链名（如 netd 的 sla_lte_dns_dnat）。
# 必须排除 -A OUTPUT 行：gdirect 之类直接在 OUTPUT 里写 tcp→15353，
# 若把 OUTPUT 当成"可串联链"会退回兜底自建链，反而抢走 OUTPUT 首位。
# 找不到自定义链返回空（此时才允许建自建链兜底）。
detect_hijack_chain() {
  command -v iptables >/dev/null 2>&1 || return 0
  iptables -t nat -S 2>/dev/null | grep 'dport 53' \
    | grep -E '\-j (REDIRECT|DNAT)' | grep -v 'DNSFILTER' \
    | grep -v -- '--to-ports 15533' | grep -v '^-A OUTPUT ' \
    | head -n 1 \
    | sed -n 's/^-A \([^ ]\{1,\}\) .*/\1/p'
}

# 可串联的上游：该端口本机确实有 DNS 服务在监听，且不是自己。
# gdirect 实测 tcp/udp 都监听 15353，但只有 tcp 会正常回 DNS 报文，
# 故探活与上游都走 tcp，避免 udp 探活误判"不可用"而丢掉串联。
chain_upstream() {
  P=$(detect_chain_port)
  [ -z "$P" ] && return 0
  [ "$P" = "15533" ] && return 0
  ss -ltnp 2>/dev/null | grep -q ":$P " || ss -lunp 2>/dev/null | grep -q ":$P " || return 0
  if probe_chain_port "$P"; then
    echo "tcp://127.0.0.1:$P"
  else
    log "串联探测失败：127.0.0.1:$P 无回包，跳过串联（避免全链路断）"
    return 0
  fi
}

# 探活：向本机某 TCP DNS 端口发一个带 2 字节长度前缀的 A 查询，回包 >20 字节才算可用
probe_chain_port() {
  PP=$1
  B=/data/adb/magisk/busybox; [ -x "$B" ] || B=busybox
  QF="$DATA/run/probe.q"; RF="$DATA/run/probe.r"
  printf '\000\035\022\064\001\000\000\001\000\000\000\000\000\000\003www\005baidu\003com\000\000\001\000\001' > "$QF"
  timeout 6 "$B" nc -w 3 127.0.0.1 "$PP" < "$QF" > "$RF" 2>/dev/null
  SZ=$(wc -c < "$RF" 2>/dev/null)
  rm -f "$QF" "$RF"
  [ "${SZ:-0}" -gt 20 ]
}

# 健康探测：向本机 UDP 15533 发真实 A 查询，回包长度正常且 rcode 为 NOERROR/NXDOMAIN 才算应答
# 进程活着但不应答（上游全挂/卡死）时必须能发现，否则劫持还在就等于全机断网
probe_local() {
  N=/system/bin/nc; [ -x "$N" ] || N=nc
  QF="$DATA/run/hq.q"; RF="$DATA/run/hr.r"
  printf '\022\064\001\000\000\001\000\000\000\000\000\000\003www\005baidu\003com\000\000\001\000\001' > "$QF"
  # UDP 必须保持 stdin 打开，否则 nc 收到 EOF 立即退出收不到回包；busybox 的 nc -u 有缺陷，用 toybox
  ( cat "$QF"; sleep 1 ) | timeout 3 "$N" -u 127.0.0.1 15533 > "$RF" 2>/dev/null
  SZ=$(wc -c < "$RF" 2>/dev/null)
  RC=$(od -An -tx1 -N4 "$RF" 2>/dev/null | tr -d ' \n' | cut -c7-8)
  rm -f "$QF" "$RF"
  [ "${SZ:-0}" -gt 20 ] || return 1
  # rcode = flags 低 4 位：0=NOERROR 3=NXDOMAIN 视为正常应答，2=SERVFAIL/5=REFUSED 视为故障
  LOW=$(( 0x${RC:-ff} & 15 ))
  [ "$LOW" -eq 0 ] || [ "$LOW" -eq 3 ]
}

# ---------- 防火墙后端 ----------
FW=""
fw_detect() {
  if command -v nft >/dev/null 2>&1; then FW=nft
  elif command -v iptables >/dev/null 2>&1; then FW=iptables
  else FW=none; fi
}

fw_clean() {
  case "$FW" in
    nft)
      nft delete table inet dnsfilter 2>/dev/null
      nft delete table inet dnsfilter_f 2>/dev/null
      ;;
    iptables)
      iptables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER 2>/dev/null
      iptables -t nat -F DNSFILTER 2>/dev/null
      iptables -t nat -X DNSFILTER 2>/dev/null
      # 清掉插在别家链里的自己那两条（别家规则不动）
      for ch in $(iptables -t nat -S 2>/dev/null | sed -n 's/^-N \([^ ]\{1,\}\)$/\1/p'); do
        while iptables -t nat -C "$ch" -p udp --dport 53 -j REDIRECT --to-ports 15533 >/dev/null 2>&1; do
          iptables -t nat -D "$ch" -p udp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null || break
        done
        while iptables -t nat -C "$ch" -m owner --uid-owner 0 -j ACCEPT >/dev/null 2>&1; do
          iptables -t nat -D "$ch" -m owner --uid-owner 0 -j ACCEPT 2>/dev/null || break
        done
      done
      if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER6 2>/dev/null
        ip6tables -t nat -F DNSFILTER6 2>/dev/null
        ip6tables -t nat -X DNSFILTER6 2>/dev/null
      fi
      iptables -t filter -D OUTPUT -j DNSFILTER_F 2>/dev/null
      iptables -t filter -F DNSFILTER_F 2>/dev/null
      iptables -t filter -X DNSFILTER_F 2>/dev/null
      ;;
  esac
}

fw_active() {
  case "$FW" in
    nft) nft list table inet dnsfilter >/dev/null 2>&1 ;;
    iptables)
      # 规则可能插在别家链（AE_OUT / sla_lte_dns_dnat 等），不一定挂在 OUTPUT 直连跳转上，
      # 因此直接遍历 nat 表所有自定义链；认不出会导致看门狗每轮重复 load_hijack 刷日志
      for _c in $(iptables -t nat -S 2>/dev/null | sed -n 's/^-N \([^ ]\{1,\}\)$/\1/p'); do
        iptables -t nat -C "$_c" -p udp --dport 53 -j REDIRECT --to-ports 15533 >/dev/null 2>&1 && return 0
      done
      return 1 ;;
    *) return 1 ;;
  esac
}

# 清掉所有别家链里属于自己的规则（换网络后旧链残留会导致双份）
cleanup_own_rules() {
  for ch in $(iptables -t nat -S 2>/dev/null | sed -n 's/^-N \([^ ]\{1,\}\)$/\1/p'); do
    case "$ch" in DNSFILTER|DNSFILTER_F) continue ;; esac
    while iptables -t nat -C "$ch" -p udp --dport 53 -j REDIRECT --to-ports 15533 >/dev/null 2>&1; do
      iptables -t nat -D "$ch" -p udp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null || break
    done
  done
}

# 清历史遗留：老版本把 53 跳到 5353/15353 的规则在升级后仍留在表里，
# 其中 tcp 那条排在新的 15533 之前会直接吃掉所有 TCP DNS 查询。
# 只删不带 --uid-owner 的条目，mihomo 的 uid0→1053 规则不动。
purge_legacy_ports() {
  command -v iptables >/dev/null 2>&1 || return 0
  _chains="OUTPUT PREROUTING POSTROUTING $(iptables -t nat -S 2>/dev/null | sed -n 's/^-N \([^ ]\{1,\}\)$/\1/p')"
  for _lp in 5353 15353; do
    for ch in $_chains; do
      case "$ch" in DNSFILTER|DNSFILTER_F) continue ;; esac
      for _proto in udp tcp; do
        _guard=0
        while [ "$_guard" -lt 12 ]; do
          _guard=$((_guard+1))
          iptables -t nat -S "$ch" 2>/dev/null \
            | grep -- "-p $_proto -m $_proto --dport 53 -j REDIRECT --to-ports $_lp" \
            | grep -v -- '--uid-owner' >/dev/null 2>&1 || break
          iptables -t nat -D "$ch" -p "$_proto" --dport 53 -j REDIRECT --to-ports "$_lp" 2>/dev/null || break
        done
      done
    done
  done
}

load_hijack() {
  if [ "$HIJACK_ENABLE" != "1" ]; then
    # 让路或关闭时必须撤掉自己的规则，避免状态与实际不符
    fw_clean
    log "劫持未启用（${CONFLICT:-开关关闭}），已清理自有规则"
    return 0
  fi
  [ "$FW" = "iptables" ] && { purge_legacy_ports; cleanup_own_rules; }
  case "$FW" in
    nft)
      NF=$DATA/run/dnsfilter.nft
      {
        echo "table inet dnsfilter {"
        echo "  chain out {"
        echo "    type nat hook output priority -150; policy accept;"
        echo "    meta l4proto udp ip daddr != 127.0.0.1 udp dport 53 redirect to :15533"
        [ "$ENABLE_V6_HIJACK" = "1" ] && \
        echo "    meta l4proto udp ip6 daddr != ::1 udp dport 53 redirect to :15533"
        echo "  }"
        echo "}"
      } > "$NF"
      nft delete table inet dnsfilter 2>/dev/null
      nft -f "$NF" 2>>"$LOG" || { log "nft 加载失败"; return 1; }
      log "nft 劫持已加载 v4=1 v6=$ENABLE_V6_HIJACK"
      ;;
    iptables)
      # 只保留一份规则：能串联就别家链，绝不再建自建链，避免 OUTPUT 首位与别家链双份命中。
      CH=$(detect_hijack_chain)
      if [ -n "$CH" ] && [ "$CH" != "OUTPUT" ]; then
        # 串联模式：先拆掉历史遗留的自建链（旧版本会重复建，导致规则双份）
        while iptables -t nat -C OUTPUT -p udp --dport 53 -j DNSFILTER >/dev/null 2>&1; do
          iptables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER 2>/dev/null || break
        done
        iptables -t nat -F DNSFILTER 2>/dev/null
        iptables -t nat -X DNSFILTER 2>/dev/null
        # 强制接管：先清掉自己的旧 udp/tcp 规则，保证幂等
        while iptables -t nat -C "$CH" -p udp --dport 53 -j REDIRECT --to-ports 15533 >/dev/null 2>&1; do
          iptables -t nat -D "$CH" -p udp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null || break
        done
        while iptables -t nat -C "$CH" -p tcp --dport 53 -j REDIRECT --to-ports 15533 >/dev/null 2>&1; do
          iptables -t nat -D "$CH" -p tcp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null || break
        done
        # 目标位置：别家把 53 钉到的重定向（1053）之前；没有则取 tcp 全量重定向（7892）之前
        POS=$(iptables -t nat -S "$CH" 2>/dev/null | awk '/--to-ports 1053/ {print NR-1; exit}')
        [ -z "$POS" ] && POS=$(iptables -t nat -S "$CH" 2>/dev/null | awk '/--to-ports 7892/ {print NR-1; exit}')
        # 关键：链内若存在别家的 53→1053 且排在本模块之前，iptables 先匹配先赢，
        # 本模块的 53→15533 将永不命中（实测:mosdns rejects 长期零增长）。必须移除后接管入口。
        RM=0
        while iptables -t nat -D "$CH" -p udp --dport 53 -j REDIRECT --to-ports 1053 2>/dev/null; do RM=$((RM + 1)); done
        while iptables -t nat -D "$CH" -p tcp --dport 53 -j REDIRECT --to-ports 1053 2>/dev/null; do RM=$((RM + 1)); done
        if [ -n "$POS" ]; then
          iptables -t nat -I "$CH" "$POS" -p udp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null
          iptables -t nat -I "$CH" "$((POS + 1))" -p tcp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null
          log "已接管 $CH 第 $POS 位：udp/tcp 53→15533（移除别家 53→1053 共 $RM 条）"
        else
          iptables -t nat -A "$CH" -p udp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null
          iptables -t nat -A "$CH" -p tcp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null
          log "已接管 $CH 链尾：udp/tcp 53→15533（链内无更早的 53 重定向，移除别家 $RM 条）"
        fi
      else
        # 兜底：没有可串联的别家链，才建自建链（追加链尾给别家让路）
        iptables -t nat -N DNSFILTER 2>/dev/null
        iptables -t nat -F DNSFILTER 2>/dev/null
        # 只放行去回环地址的查询（本机服务互访），其余 udp 53 一律跳 15533。
        # tcp 53 不碰：mosdns 只监听 UDP，留一条 tcp RETURN 反而会抢在别家前面造成泄漏，
        # 交回系统/别家模块处理即可。
        # 注意：不能按 uid 0 放行——Android 的 netd 本身以 root 运行，
        # 放行 root 等于放行全部系统解析，广告拦截会整体失效。
        iptables -t nat -A DNSFILTER -d 127.0.0.0/8 -j RETURN
        iptables -t nat -A DNSFILTER -p udp --dport 53 -j REDIRECT --to-ports 15533
        while iptables -t nat -C OUTPUT -p udp --dport 53 -j DNSFILTER >/dev/null 2>&1; do
          iptables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER 2>/dev/null || break
        done
        if [ "$AUTO_TAKEOVER" = "1" ] || [ "$FORCE_TAKEOVER" = "1" ]; then
          iptables -t nat -I OUTPUT 1 -p udp --dport 53 -j DNSFILTER
        else
          iptables -t nat -A OUTPUT -p udp --dport 53 -j DNSFILTER
        fi
        log "无可串联链，已建自建链 DNSFILTER 并挂 OUTPUT（单份）"
      fi
      if [ "$ENABLE_V6_HIJACK" = "1" ]; then
        # 部分设备内核没有 ip6tables nat 表，命令存在但整表不可用；
        # 此时不能直接执行，否则每次加载都往标准错误刷屏，日志还会假装 v6 已加载
        if ip6tables -t nat -S >/dev/null 2>&1; then
          ip6tables -t nat -N DNSFILTER6 2>/dev/null
          ip6tables -t nat -F DNSFILTER6 2>/dev/null
          ip6tables -t nat -A DNSFILTER6 -d ::1 -j RETURN 2>/dev/null
          ip6tables -t nat -A DNSFILTER6 -p udp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null
          if [ "$AUTO_TAKEOVER" = "1" ] || [ "$FORCE_TAKEOVER" = "1" ]; then
            while ip6tables -t nat -C OUTPUT -p udp --dport 53 -j DNSFILTER6 >/dev/null 2>&1; do
              ip6tables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER6 2>/dev/null || break
            done
            ip6tables -t nat -I OUTPUT 1 -p udp --dport 53 -j DNSFILTER6 2>/dev/null
          else
            ip6tables -t nat -C OUTPUT -p udp --dport 53 -j DNSFILTER6 >/dev/null 2>&1 || \
              ip6tables -t nat -A OUTPUT -p udp --dport 53 -j DNSFILTER6 2>/dev/null
          fi
          V6STATE=1
        else
          V6STATE=0
          log "ip6tables nat 表在本机不可用，v6 劫持跳过（开关保持开启，设备支持后自动生效）"
        fi
      else
        V6STATE=0
      fi
      log "iptables 劫持已加载 v4=1 v6=${V6STATE:-0}（含 root/回环放行，防自环）"
      ;;
    *)
      log "无可用防火墙后端，跳过劫持"
      return 1
      ;;
  esac

  if [ "$ENABLE_DOH_BLOCK" = "1" ]; then
    if [ "$FW" = "nft" ]; then
      NF2=$DATA/run/dnsfilter_f.nft
      {
        echo "table inet dnsfilter_f {"
        echo "  chain out {"
        echo "    type filter hook output priority 0; policy accept;"
        echo "    meta l4proto tcp tcp dport 853 reject with tcp reset"
        echo "  }"
        echo "}"
      } > "$NF2"
      nft delete table inet dnsfilter_f 2>/dev/null
      nft -f "$NF2" 2>>"$LOG" && log "DoT(853) 拦截已启用"
    else
      iptables -t filter -N DNSFILTER_F 2>/dev/null
      iptables -t filter -A DNSFILTER_F -p tcp --dport 853 -j REJECT
      iptables -t filter -C OUTPUT -j DNSFILTER_F >/dev/null 2>&1 || \
        iptables -t filter -A OUTPUT -j DNSFILTER_F
      log "DoT(853) 拦截已启用"
    fi
  fi
}

# ---------- 跟随系统 DNS ----------
# 从当前活动网络读取下发的 DNS（仅取 IPv4，避免 %zone 链路本地地址）
detect_sys_dns() {
  # 逐个网络块收集，跳过空 DnsAddresses（IMS 等网络常为空），取前两个可用 IPv4
  dumpsys connectivity 2>/dev/null \
    | grep -o 'DnsAddresses: \[[^]]*\]' \
    | sed 's/DnsAddresses: \[//;s/\]//' | tr ',' '\n' \
    | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s|^/||;s/%[A-Za-z0-9_.-]*$//' \
    | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' \
    | grep -v '^127\.' | uniq | head -n 2
}

# 上游是否配置为跟随系统
upstream_is_system() {
  grep -qE '^[[:space:]]*system[[:space:]]*$' "$DATA/config/upstream.txt" 2>/dev/null
}

# 网络切换（换 WiFi / 切移动数据）后自动更新上游
check_upstream_change() {
  upstream_is_system || return 0
  NEW=$(detect_sys_dns | tr '\n' ' ')
  # 取不到（断网 / 切换瞬间）不动，等下一轮
  [ -z "$NEW" ] && return 0
  OLD=$(cat "$DATA/run/upstream.sig" 2>/dev/null)
  [ "$NEW" = "$OLD" ] && return 0
  log "网络 DNS 变化：'${OLD}' -> '${NEW}'，重建上游并重载"
  echo "$NEW" > "$DATA/run/upstream.sig"
  stop_mosdns
  sleep 1
  if start_mosdns; then
    [ "$HIJACK_ENABLE" = "1" ] && load_hijack
    log "上游已切换为新网络 DNS"
  else
    log "切换后 mosdns 启动失败"
  fi
}

# 订阅自动更新：到期才拉取（SUB_AUTO_UPDATE=1 且距上次编译超过 SUB_UPDATE_HOURS 小时）
check_sub_update() {
  [ "$SUB_AUTO_UPDATE" = "1" ] || return 0
  H=${SUB_UPDATE_HOURS:-6}
  case "$H" in ''|*[!0-9]*) H=6 ;; esac
  [ "$H" -lt 1 ] && H=1
  [ "$H" -gt 720 ] && H=720
  NOW=$(date +%s 2>/dev/null)
  [ -n "$NOW" ] || return 0
  LAST=0
  [ -f "$DATA/rules/block.txt" ] && LAST=$(stat -c %Y "$DATA/rules/block.txt" 2>/dev/null)
  LAST=${LAST:-0}
  [ $((NOW - LAST)) -ge $((H * 3600)) ] || return 0
  LOCK="$DATA/run/subupdate.lock"
  if [ -f "$LOCK" ]; then
    # 锁只按时间判定：拉订阅最长约 5 分钟，超过阈值一律视为残留（被 kill / 重装 / 热重启都不会清锁）
    LT=$(stat -c %Y "$LOCK" 2>/dev/null); LT=${LT:-0}
    STALE=1200
    if [ $((NOW - LT)) -lt "$STALE" ]; then
      return 0
    fi
    log "订阅锁已残留 $(((NOW - LT) / 60)) 分钟（阈值 $((STALE / 60)) 分），自动清除后重试"
    rm -f "$LOCK"
  fi
  : > "$LOCK"
  log "订阅自动更新：距上次 $(((NOW - LAST) / 3600)) 小时（周期 ${H}h），开始拉取"
  (
    sh "$MODDIR/bin/rulec.sh" --apply >/dev/null 2>&1
    rm -f "$DATA/run/subupdate.lock"
    log "订阅自动更新完成，拦截规则 $(grep -c '' "$DATA/rules/block.txt" 2>/dev/null) 条"
  ) &
}

# 清理遗留任务文件：面板每次操作生成 run/job-*.json，正常结束会删；
# 面板被关/kill 会残留，超过 24 小时的一律清掉（旧版本实测留有 5 个 12-05 的僵尸文件）
cleanup_stale_jobs() {
  T=$(date +%s 2>/dev/null); [ -n "$T" ] || return 0
  for f in "$DATA/run/job-"*.json; do
    [ -f "$f" ] || continue
    M=$(stat -c %Y "$f" 2>/dev/null); M=${M:-0}
    [ $((T - M)) -gt 86400 ] && rm -f "$f"
  done
}

# ---------- mosdns ----------
# 升级迁移：旧版 config.yaml.tpl 里写死的监听端口还是 5353/15353，
# 用户配置被原样保留后 mosdns 会照着旧端口绑，必须就地改成当前端口。
migrate_config_ports() {
  [ -f "$CONF_SRC" ] || return 0
  if grep -q ':5353\|:15353' "$CONF_SRC" 2>/dev/null; then
    sed -i 's/:5353/:15533/g; s/:15353/:15533/g' "$CONF_SRC" 2>/dev/null
    log "旧配置监听端口已迁移到 15533"
  fi
}

build_conf() {
  [ -f "$CONF_SRC" ] || { log "缺少配置模板 $CONF_SRC"; return 1; }
  migrate_config_ports
  [ -f "$DATA/rules/block.txt" ] || : > "$DATA/rules/block.txt"
  [ -f "$DATA/rules/whitelist.txt" ] || : > "$DATA/rules/whitelist.txt"

  # 收集上游（最多 4 个）。一律要求 IP 形式或显式协议，避免解析上游域名形成循环
  UL=""
  CNT=0
  # 串联别家 DNS 服务（默认关闭：实测 gdirect 不回应本机转发，开启会解析全断）
  CHAIN_UP=""
  [ "$CHAIN_UPSTREAM" = "1" ] && CHAIN_UP=$(chain_upstream)
  if [ -n "$CHAIN_UP" ]; then
    UL="$UL        - addr: \"$CHAIN_UP\"
"
    CNT=$((CNT+1))
    log "串联既有 DNS 服务：$CHAIN_UP"
  fi
  # 跟随系统：从当前活动网络读取下发的 DNS
  SYSALL=""
  if [ -f "$DATA/config/upstream.txt" ]; then
    while IFS= read -r L; do
      L=$(printf '%s' "$L" | tr -d '\r ')
      [ -z "$L" ] && continue
      case "$L" in \#*) continue ;; esac
      # system 关键字：展开为当前活动网络下发的 DNS（严格跟随系统，不写死任何固定上游）
      if [ "$L" = "system" ]; then
        SYS=""
        _try=0
        while [ "$_try" -lt 6 ]; do
          SYS=$(detect_sys_dns)
          [ -n "$SYS" ] && break
          _try=$((_try+1))
          sleep 1
        done
        if [ -z "$SYS" ]; then
          log "未取到系统 DNS（已重试 ${_try} 次），本轮不启动，等网络就绪后由看门狗重试"
          return 1
        fi
        for ip in $SYS; do
          UL="$UL        - addr: \"tcp://$ip:53\"
"
          SYSALL="$SYSALL$ip "
          CNT=$((CNT+1))
          log "跟随系统 DNS（TCP 上游）：$ip"
          [ "$CNT" -ge 4 ] && break
        done
        [ "$CNT" -ge 4 ] && break
        continue
      fi
      case "$L" in
        http://*|https://*|tls://*|quic://*|udp://*|tcp://*) ;;
        *) case "$L" in *:*) L="tcp://$L" ;; *) L="tcp://$L:53" ;; esac ;;
      esac
      UL="$UL        - addr: \"$L\"
"
      CNT=$((CNT+1))
      [ "$CNT" -ge 4 ] && break
    done < "$DATA/config/upstream.txt"
  fi
  if [ -z "$UL" ]; then
    log "upstream.txt 未配置有效上游，本轮不启动（严格跟随系统，不写死固定上游）"
    return 1
  fi

  LVL="warn"
  [ "$ENABLE_QUERY_LOG" = "1" ] && LVL="info"

  # 多行占位用逐行输出替换（设备无 awk，且 sed 不便插入多行）
  while IFS= read -r LINE; do
    case "$LINE" in
      *__UPSTREAM_LIST__*) printf '%s\n' "$UL" ;;
      *) printf '%s\n' "$LINE" ;;
    esac
  done < "$CONF_SRC" | sed -e "s|__LEVEL__|$LVL|g" -e "s|__CONC__|$CNT|g" -e "s|__CACHE_SIZE__|${CACHE_SIZE:-65536}|g" > "$CONF_RUN"
  # 记录当前生效的系统 DNS 指纹，供网络切换检测比对
  upstream_is_system && echo "$SYSALL" > "$DATA/run/upstream.sig"
  log "上游配置：$CNT 个"
}

start_mosdns() {
  [ -x "$MODDIR/bin/mosdns" ] || { log "bin/mosdns 不可执行"; return 1; }
  # 已有健康实例则复用，避免无谓重启（热加载/接管场景）
  MP=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
  if [ -n "$MP" ] && kill -0 "$MP" 2>/dev/null && ss -lun 2>/dev/null | grep -q '127.0.0.1:15533'; then
    log "mosdns 健康，复用 pid=$MP"
    return 0
  fi
  # 唯一实例：清掉一切残留 mosdns（含旧看门狗启动的），避免 15533 双监听
  for p in $(pidof mosdns 2>/dev/null); do
    [ "$p" = "$SELFPID" ] && continue
    _pc=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)
    case "$_pc" in *dns-filter/bin/mosdns*) kill "$p" 2>/dev/null ;; esac
  done
  rm -f "$DATA/run/mosdns.pid"
  sleep 1
  build_conf || return 1
  "$MODDIR/bin/mosdns" start -c "$CONF_RUN" -d "$DATA/run" >/dev/null 2>&1 &
  echo $! > "$DATA/run/mosdns.pid"
  # 给二进制足够启动时间，避免误判失败
  i=0
  while [ $i -lt 8 ]; do
    sleep 1
    PID=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
      if ss -lun 2>/dev/null | grep -q ':15533'; then
        log "mosdns 已启动 pid=$PID"
        return 0
      fi
    else
      log "mosdns 进程已退出"
      return 1
    fi
    i=$((i+1))
  done
  log "mosdns 未在 8s 内监听 15533"
  return 1
}

stop_mosdns() {
  PID=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
  [ -n "$PID" ] && kill "$PID" 2>/dev/null
  for p in $(pidof mosdns 2>/dev/null); do
    [ "$p" = "$SELFPID" ] && continue
    _pc=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)
    case "$_pc" in *dns-filter/bin/mosdns*) kill "$p" 2>/dev/null ;; esac
  done
  rm -f "$DATA/run/mosdns.pid"
}

write_state() {
  MOS=0
  PID=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
  [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && MOS=1
  HJ=0
  fw_active && HJ=1
  V6=0
  if [ "$ENABLE_V6_HIJACK" = "1" ] && ip6tables -t nat -S >/dev/null 2>&1; then V6=1; fi
  cat > "$STATE" <<EOF
{"mosdns":$MOS,"hijack":$HJ,"v6":$V6,"fw":"$FW","conflict":"$CONFLICT","updated":"$(date '+%Y-%m-%d %H:%M:%S')"}
EOF
}

# ---------- 主流程 ----------
# 运行目录清理：job 状态文件 3 天、上传缓冲 1 天、编译临时目录 1 天，过期即删
prune_run() {
  NOWP=$(date +%s)
  for f in "$DATA"/run/job-*.json; do
    [ -f "$f" ] || continue
    T=$(stat -c %Y "$f" 2>/dev/null || echo 0)
    [ "$T" != "0" ] && [ $((NOWP - T)) -gt 259200 ] && rm -f "$f"
  done
  for f in "$DATA"/run/blob/*.b64; do
    [ -f "$f" ] || continue
    T=$(stat -c %Y "$f" 2>/dev/null || echo 0)
    [ "$T" != "0" ] && [ $((NOWP - T)) -gt 86400 ] && rm -f "$f"
  done
  for d in "$DATA"/run/tmp.*; do
    [ -d "$d" ] || continue
    T=$(stat -c %Y "$d" 2>/dev/null || echo 0)
    [ "$T" != "0" ] && [ $((NOWP - T)) -gt 7200 ] && rm -rf "$d"
  done
  [ -f "$DATA/run/config.runtime.toml" ] && rm -f "$DATA/run/config.runtime.toml"
  return 0
}

main() {  # main 在子 shell 中运行，$$ 是外层父 shell，必须取真实 pid。
  # 不能用 $(readlink /proc/self)：命令替换会 fork 临时进程，/proc/self 指向它，记下的 pid 恒错。
  # 用内建 read 在当前 shell 打开 /proc/self/stat，第一列才是本进程 pid。
  read -r SELFPID _ < /proc/self/stat 2>/dev/null
  [ -z "$SELFPID" ] && SELFPID=$$
  prune_run
  # 诊断：被信号杀死时留证（正常不该出现）
  LOCKD="$DATA/run/start.lockd"
  # 只删自己的锁：没抢到锁的实例退出时若 rm -rf，会把持有者的锁删掉，
  # 下一个迟迟来的实例（如 zz 兜底守护拉起的）就会误判"无锁"而重复启动，形成双实例。
  LOCKD_REL(){ LP=$(cat "$LOCKD/pid" 2>/dev/null); [ "$LP" = "$SELFPID" ] && rm -rf "$LOCKD"; }
  trap 'LOCKD_REL; log "看门狗收到 TERM(pid=$SELFPID)"; exit 0' TERM
  trap 'LOCKD_REL; log "看门狗收到 HUP(pid=$SELFPID)"; exit 0' HUP
  trap 'LOCKD_REL; log "看门狗收到 INT(pid=$SELFPID)"; exit 0' INT
  trap 'LOCKD_REL' EXIT

  # 并发启动互斥：开机时 boot.sh、zz 兜底守护、手动启动可能同时拉起多份，
  # 单例守卫要靠 watchdog.pid，而它要等启动末尾才写，中间这段窗口会漏。这里用 mkdir 原子抢锁补齐。
  if ! mkdir "$LOCKD" 2>/dev/null; then
    # 对方刚 mkdir 还没写 pid，不能当成残留锁直接删，先等它写（最多 5 秒）
    LP=""; _i=0
    while [ $_i -lt 25 ]; do
      LP=$(cat "$LOCKD/pid" 2>/dev/null)
      [ -n "$LP" ] && break
      sleep 0.2
      _i=$((_i+1))
    done
    if [ -n "$LP" ] && [ "$LP" != "$SELFPID" ] && kill -0 "$LP" 2>/dev/null; then
      log "另一实例正在启动 pid=$LP，本实例退出"
      exit 0
    fi
    # 确实是没有主的残留锁，清掉重抢
    rm -rf "$LOCKD"
    mkdir "$LOCKD" 2>/dev/null || { log "抢启动锁失败，本实例退出"; exit 0; }
  fi
  echo "$SELFPID" > "$LOCKD/pid"

  # 清旧版遗留的 webroot（运行态兜底）
  # KernelSU/APatch 见到模块根目录有 webroot/index.html 就在卡片上生成 WebUI 入口，
  # 那个入口跑不了本模块的 CGI，只会白屏乱码。安装脚本只能清 modules_update 那一侧，
  # 从旧版升级后 modules 里的旧目录会被热合并原样留下，所以每次启动再兜一次。
  if [ -e "$MODDIR/webroot" ]; then
    rm -rf "$MODDIR/webroot"
    log "已清除旧版遗留的 webroot（KSU WebUI 入口随之消失）"
  fi

  load_switches
  fw_detect

  # 单例守卫：已有存活看门狗才退出；否则即使 mosdns 在跑也接管（补看门狗），避免孤儿进程
  WPID=$(cat "$DATA/run/watchdog.pid" 2>/dev/null)
  if [ -n "$WPID" ] && [ "$WPID" != "$SELFPID" ] && kill -0 "$WPID" 2>/dev/null; then
    WCMD=$(tr '\0' ' ' < "/proc/$WPID/cmdline" 2>/dev/null)
    case "$WCMD" in
      *dns-filter/service.sh*)
        log "看门狗已在运行 pid=$WPID，本实例退出"
        exit 0;;
    esac
  fi

  # 15533 上已有本模块 mosdns：接管，补写 pid 文件，交给 start_mosdns 复用
  P15533=$(ss -lunp 2>/dev/null | grep '127.0.0.1:15533' | sed -n 's/.*pid=\([0-9]\{1,\}\).*/\1/p' | head -n1)
  if [ -n "$P15533" ]; then
    C15533=$(tr '\0' ' ' < "/proc/$P15533/cmdline" 2>/dev/null)
    case "$C15533" in
      *dns-filter/bin/mosdns*) echo "$P15533" > "$DATA/run/mosdns.pid" ;;
    esac
  fi

  # 开机时 Wi-Fi/移动数据往往还没就绪：最多等 120 秒，
  # 取到系统下发的 DNS 或外网可达即继续，不等死。
  i=0
  while [ $i -lt 40 ]; do
    [ -n "$(detect_sys_dns 2>/dev/null)" ] && break
    ping -c 1 -W 2 223.5.5.5 >/dev/null 2>&1 && break
    sleep 3
    i=$((i+1))
  done
  log "启动流程：fw=$FW，等网 ${i} 轮"

  CONFLICT=""
  OWNER=$(detect_dns_owner)
  if [ -n "$OWNER" ]; then
    ONAME=${OWNER% *}
    OPID=${OWNER#* }
    MYPID=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
    if [ "$OPID" != "$MYPID" ]; then
      CONFLICT="$ONAME"
      if [ "$AUTO_TAKEOVER" = "1" ]; then
        log "检测到 $ONAME(pid=$OPID) 占用 53，自动接管（其服务作为串联上游）"
      else
        HIJACK_ENABLE=0
        log "检测到 $ONAME(pid=$OPID) 占用 DNS，让路不劫持"
      fi
    fi
  fi

  # 别家已在 nat OUTPUT 劫持 udp/53（如重定向到自己的端口）
  DUP=$(detect_dns_hijack_conflict)
  if [ -n "$DUP" ]; then
    CONFLICT="existing-dns-hijack"
    if [ "$AUTO_TAKEOVER" = "1" ]; then
      log "已有 DNS 劫持规则，自动接管并串联：$DUP"
    elif [ "$FORCE_TAKEOVER" != "1" ]; then
      HIJACK_ENABLE=0
      log "已有 DNS 劫持规则，让路不接管：$DUP"
    fi
  fi

  if start_mosdns; then
    load_hijack
  else
    # 服务起不来绝不劫持，否则 DNS 指向空端口直接断网
    HIJACK_ENABLE=0
    fw_clean
    log "mosdns 未启动，跳过劫持以防断网"
  fi
  write_state

  # 首次规则编译（后台）
  if [ ! -s "$DATA/rules/block.txt" ] && [ -x "$MODDIR/bin/rulec.sh" ]; then
    ( sh "$MODDIR/bin/rulec.sh" --apply >/dev/null 2>&1 ) &
  fi

  echo "$SELFPID" > "$DATA/run/watchdog.pid"
  rm -rf "$LOCKD"
  LOOP=0
  BAD=0        # 连续无应答次数
  FOOPEN=0     # 1 = 已因 DNS 假死临时摘掉劫持
  PID_LAST=""  # 上轮 mosdns pid，变化即视为重载/重启
  while [ -f "$MODDIR/service.sh" ]; do
    sleep 5
    LOOP=$((LOOP+1))
    # 每 60 秒检查一次网络下发的 DNS 是否变化（换 WiFi / 切移动数据）
    if [ $((LOOP % 12)) -eq 0 ]; then
      check_upstream_change
      check_sub_update
      cleanup_stale_jobs
    fi
    # pid 变化（rulec 重载/正常重启）时重置计数，避免重载窗口被误判成故障
    PID_NOW=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
    if [ "$PID_NOW" != "$PID_LAST" ]; then
      BAD=0
      PID_LAST=$PID_NOW
    fi
    # 每轮探一次：本机 15533 是否真的能应答（进程假死时劫持必须摘掉，否则全机断网）
    if [ "$HIJACK_ENABLE" = "1" ] && [ "$FW" != "none" ] && [ -n "$PID_NOW" ] && kill -0 "$PID_NOW" 2>/dev/null; then
      if probe_local; then
        BAD=0
        if [ "$FOOPEN" = "1" ]; then
          log "DNS 已恢复应答，重新接管劫持"
          FOOPEN=0
          load_hijack
          write_state
        fi
      else
        BAD=$((BAD+1))
        log "DNS 探测无应答（连续 $BAD 次）"
        if [ "$BAD" -ge 2 ] && [ "$FOOPEN" = "0" ]; then
          log "DNS 连续 $BAD 次无应答，fail-open 摘掉劫持（退回系统 DNS，防全机断网）"
          fw_clean
          FOOPEN=1
          write_state
        fi
      fi
    fi
    if ! fw_active && [ "$HIJACK_ENABLE" = "1" ] && [ "$FOOPEN" = "0" ]; then
      load_hijack
      write_state
    fi
    # 别家链被重建会冲掉我们插的那两条，每轮补回（只补自己，不动别家）
    if [ "$HIJACK_ENABLE" = "1" ] && [ "$FW" = "iptables" ] && [ "$FOOPEN" = "0" ]; then
      CH2=$(detect_hijack_chain)
      if [ -n "$CH2" ] && [ "$CH2" != "OUTPUT" ]; then
        # 串联模式下保持单份：别家链在场时摘掉可能残留的自建链挂载
        while iptables -t nat -C OUTPUT -p udp --dport 53 -j DNSFILTER >/dev/null 2>&1; do
          iptables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER 2>/dev/null || break
        done
        # 别家链被重建会冲掉或前移我们的规则：只要 53 的第一条重定向不是 15533，立即重排
        # 只看「53 的重定向」规则：链首那批 -d 指定 IP 的 RETURN 属放行，不算抢入口
        FIRST53=$(iptables -t nat -S "$CH2" 2>/dev/null | awk '/--dport 53/ && /REDIRECT/ {print; exit}')
        case "$FIRST53" in
          *"to-ports 15533"*) : ;;
          *) load_hijack ;;
        esac
      fi
    fi
    PID=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
    if [ -z "$PID" ] || ! kill -0 "$PID" 2>/dev/null; then
      log "mosdns 已退出，看门狗重启"
      if ! start_mosdns; then
        log "重启失败，撤掉劫持避免断网"
        fw_clean
        write_state
      fi
    fi
  done
  log "看门狗已退出循环"
}

main &
wait
