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

# 权限口径（骨架 §21.1）：目录 755、普通文件 644、私有状态目录 700，other 位不许写。
# umask 必须显式设：adb/su 侧的 umask 常见 000，mkdir 出来就是 777、日志文件是 666。
# 实测 v1.4.5 及以前：rules/ 与 log/ 是 777，dns-filter.log 是 666。
umask 022
mkdir -p "$DATA/run" "$DATA/log" "$DATA/rules"
chmod 700 "$DATA/run" 2>/dev/null
chmod 755 "$DATA/log" "$DATA/rules" "$DATA/config" 2>/dev/null
chmod 644 "$LOG" "$DATA"/rules/* "$DATA"/config/* 2>/dev/null
find "$DATA/run" -maxdepth 1 -type f -exec chmod 644 {} \; 2>/dev/null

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
  ENABLE_QUERY_LOG=0; SUB_UPDATE_HOURS=6; FORCE_TAKEOVER=0; AUTO_TAKEOVER=1; CHAIN_UPSTREAM=0; CACHE_SIZE=4096
  SUB_AUTO_UPDATE=1; WL_ENABLE=1; BL_ENABLE=1; INSECURE_DOH=0
  _F="$DATA/config/switches.conf"
  [ -f "$_F" ] && . "$_F"
  # 开关默认值：只在键缺失时补默认（1=开）。
  # 用户显式写成 0 时必须尊重，不然每次启动强行改回 1，面板与手工配置等于无效。
  if [ -f "$_F" ]; then
    for _kv in HIJACK_ENABLE=1 AUTO_TAKEOVER=1 INSECURE_DOH=0; do
      _k=${_kv%%=*}; _v=${_kv#*=}
      grep -q "^$_k=" "$_F" 2>/dev/null || echo "$_k=$_v" >> "$_F"
    done
  fi
  # 缓存规模硬上限（v1.3.1）：实测该缓存每条目约 100KB，65536 条会填出约 6.5GB
  # 旧 switches.conf 里的 65536 会照旧生效，这里统一钳到 4096，与模板默认一致
  case "$CACHE_SIZE" in ''|*[!0-9]*) CACHE_SIZE=4096 ;; esac
  if [ "$CACHE_SIZE" -gt 4096 ]; then
    CACHE_SIZE=4096
    log "CACHE_SIZE 超过安全上限，已钳到 4096（v1.3.1 内存修复）"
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

# 别家做 53 跳转所在的自定义链名（如 netd 的 sla_lte_dns_dnat、sla_wlan0_dns_dnat）。
# 必须排除 -A OUTPUT 行：gdirect 之类直接在 OUTPUT 里写 tcp→15353，
# 若把 OUTPUT 当成"可串联链"会退回兜底自建链，反而抢走 OUTPUT 首位。
# 返回全部命中链（每行一个）：WiFi 与移动数据各有一条 dnat 链，
# 只接管其中一条时另一条网络下的查询根本不进 mosdns（实测 WiFi 下拦截全失效）。
# 找不到自定义链返回空（此时才允许建自建链兜底）。
detect_hijack_chains() {
  command -v iptables >/dev/null 2>&1 || return 0
  iptables -t nat -S 2>/dev/null | grep 'dport 53' \
    | grep -E '\-j (REDIRECT|DNAT)' | grep -v 'DNSFILTER' \
    | grep -v -- '--to-ports 15533' | grep -v '^-A OUTPUT ' \
    | sed -n 's/^-A \([^ ]\{1,\}\) .*/\1/p' | sort -u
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
  ( cat "$QF"; sleep 1 ) | timeout 2 "$N" -u 127.0.0.1 15533 > "$RF" 2>/dev/null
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
      peer_returns_clean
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
      # 只认「链内第一条 53 跳转」是本模块的 15533。
      # netd 会把「DNS 按网络定向」的 mark-DNAT（--mark 0x100 -j DNAT --to-destination 192.168.1.1
      # 或 --mark 0x400 → 运营商 DNS）下在链头，iptables 先匹配先赢；
      # 本模块规则若只追加链尾就永不命中，App 查询全被 netd 抢先导走，过滤形同没开（v1.3.9 实测）。
      # 只看 -j DNAT/REDIRECT 的 53 规则，RETURN 类放行（PEER/回环）不计入。
      for _c in $(iptables -t nat -S 2>/dev/null | sed -n 's/^-N \([^ ]\{1,\}\)$/\1/p'); do
        _ln=$(iptables -t nat -S "$_c" 2>/dev/null | awk '/-p udp -m udp --dport 53 / && /to-ports 15533/ {print NR; exit}')
        [ -n "$_ln" ] || continue
        _bd=$(iptables -t nat -S "$_c" 2>/dev/null | awk '/--dport 53 / && /-j (DNAT|REDIRECT)/ && !/15533/ {print NR; exit}')
        if [ -z "$_bd" ] || [ "$_ln" -le "$_bd" ]; then return 0; fi
        return 1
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

# ---------- 上游地址放行（防自环，v1.3.3） ----------
# mosdns 自己发出的上游查询同样是本机出站包，一样会命中本模块的 53 劫持规则：
# 被 REDIRECT 回 15533 后又当成一条全新客户端查询处理，再 forward 再被劫回，形成自环。
# 每层等 5 秒超时、UDP 上游每秒重发、udp_server 每包起一个 goroutine 且无并发上限，
# 实测 20 QPS 即可在 14 秒堆到 15.7 万 goroutine、1.55 GB RSS（手机侧表现为 6-7 GB + OOM）。
# 所以必须在所有 53 劫持规则之前，单独放行"发往上游地址的 UDP 53"。
peer_ips() {
  [ -f "$DATA/run/upstream.peers" ] || return 0
  grep -E '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$' "$DATA/run/upstream.peers" 2>/dev/null | sort -u
}

peer_returns_clean() {
  command -v iptables >/dev/null 2>&1 || return 0
  iptables -t nat -S OUTPUT 2>/dev/null | grep -- 'DNSFILTER_PEER' | sed 's/^-A /-D /' \
    | while IFS= read -r _r; do eval "iptables -t nat $_r" 2>/dev/null; done
  if [ -f "$DATA/run/upstream.peers.applied" ]; then
    while IFS= read -r _ip; do
      [ -n "$_ip" ] || continue
      while iptables -t nat -C OUTPUT -d "$_ip" -p udp --dport 53 -j RETURN >/dev/null 2>&1; do
        iptables -t nat -D OUTPUT -d "$_ip" -p udp --dport 53 -j RETURN 2>/dev/null || break
      done
    done < "$DATA/run/upstream.peers.applied"
    rm -f "$DATA/run/upstream.peers.applied"
  fi
}

peer_returns_apply() {
  command -v iptables >/dev/null 2>&1 || return 0
  peer_returns_clean
  peer_ips > "$DATA/run/upstream.peers.list" 2>/dev/null
  [ -s "$DATA/run/upstream.peers.list" ] || { log "上游地址列表为空，防自环放行未插入"; return 0; }
  _n=0
  while IFS= read -r _ip; do
    [ -n "$_ip" ] || continue
    if iptables -t nat -I OUTPUT 1 -d "$_ip" -p udp --dport 53 -m comment --comment DNSFILTER_PEER -j RETURN 2>/dev/null; then
      echo "$_ip" >> "$DATA/run/upstream.peers.applied"
      _n=$((_n+1))
    elif iptables -t nat -I OUTPUT 1 -d "$_ip" -p udp --dport 53 -j RETURN 2>/dev/null; then
      echo "$_ip" >> "$DATA/run/upstream.peers.applied"
      _n=$((_n+1))
    fi
  done < "$DATA/run/upstream.peers.list"
  # 插入条数落盘：后面挂自建链跳转要插在 PEER 之后，不能靠 grep 计数
  # （comment 模块不可用时退化规则没有 DNSFILTER_PEER 注释，grep 会数成 0）
  echo "$_n" > "$DATA/run/peers.count"
  log "防自环放行：OUTPUT 首位已插 $_n 条上游地址 RETURN"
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
  # 防自环：必须插在任何 53 劫持规则之前（OUTPUT 首位，先于别家链）
  [ "$FW" = "iptables" ] && peer_returns_apply
  case "$FW" in
    nft)
      NF=$DATA/run/dnsfilter.nft
      {
        echo "table inet dnsfilter {"
        echo "  chain out {"
        echo "    type nat hook output priority -150; policy accept;"
        # 防自环：上游地址的 53 必须先 return，否则 mosdns 出站被劫回自身
        peer_ips | while IFS= read -r _ip; do
          [ -n "$_ip" ] && echo "    meta l4proto udp ip daddr $_ip udp dport 53 return"
        done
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
      CHS=$(detect_hijack_chains)
      if [ -n "$CHS" ]; then
        # 串联模式：先拆掉历史遗留的自建链（旧版本会重复建，导致规则双份）
        while iptables -t nat -C OUTPUT -p udp --dport 53 -j DNSFILTER >/dev/null 2>&1; do
          iptables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER 2>/dev/null || break
        done
        iptables -t nat -F DNSFILTER 2>/dev/null
        iptables -t nat -X DNSFILTER 2>/dev/null
        # 逐条链接管：WiFi 是 sla_wlan0_dns_dnat、移动数据是 sla_lte_dns_dnat，各一条。
        # 只挂一条时另一种网络下的查询根本不进 mosdns，拦截等于没开。
        for CH in $CHS; do
          [ "$CH" = "OUTPUT" ] && continue
          iptables -t nat -S "$CH" >/dev/null 2>&1 || continue
          # 强制接管：先清掉自己的旧 udp/tcp 规则，保证幂等
          while iptables -t nat -C "$CH" -p udp --dport 53 -j REDIRECT --to-ports 15533 >/dev/null 2>&1; do
            iptables -t nat -D "$CH" -p udp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null || break
          done
          while iptables -t nat -C "$CH" -p tcp --dport 53 -j REDIRECT --to-ports 15533 >/dev/null 2>&1; do
            iptables -t nat -D "$CH" -p tcp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null || break
          done
          # 目标位置：链内第一条 53 跳转（DNAT/REDIRECT）之前，最少也是第 1 位。
          # netd 的「DNS 按网络定向」mark-DNAT（--mark 0x100 → 192.168.1.1、
          # --mark 0x400 → 202.102.213.68）就下在链头；只追加链尾则本模块规则
          # 永不命中，App 的 DNS 全被绕过、过滤形同没开（v1.3.9 实测）。
          POS=$(iptables -t nat -S "$CH" 2>/dev/null | awk '/--dport 53 / && /-j (DNAT|REDIRECT)/ && !/15533/ {print NR-1; exit}')
          [ -z "$POS" ] && POS=1
          # 别家的 53→1053（mihomo 兜底）若在链内，先摘掉再接管，避免与 15533 抢
          RM=0
          while iptables -t nat -D "$CH" -p udp --dport 53 -j REDIRECT --to-ports 1053 2>/dev/null; do RM=$((RM + 1)); done
          while iptables -t nat -D "$CH" -p tcp --dport 53 -j REDIRECT --to-ports 1053 2>/dev/null; do RM=$((RM + 1)); done
          iptables -t nat -I "$CH" "$POS" -p udp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null
          if mosdns_tcp_alive; then
            iptables -t nat -I "$CH" "$((POS + 1))" -p tcp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null
            log "已接管 $CH 第 $POS 位（链头优先）：udp/tcp 53→15533（摘别家 53→1053 共 $RM 条）"
          else
            # mosdns 只在 15533 开了 UDP（实测 pid 11770 就是这种半启动态）。
            # 这时再把 tcp 53 指过去，TCP DNS 会打到没有监听的门上，解析直接失败；
            # 宁可让 TCP DNS 走系统，也不要留一条指向死端口的劫持。
            while iptables -t nat -D "$CH" -p tcp --dport 53 -j REDIRECT --to-ports 15533 2>/dev/null; do :; done
            log "已接管 $CH 第 $POS 位（链头优先）：仅 udp 53→15533（mosdns 未开 TCP，tcp 不劫）"
          fi
        done
      else
        # 兜底：没有可串联的别家链，才建自建链（追加链尾给别家让路）
        iptables -t nat -N DNSFILTER 2>/dev/null
        iptables -t nat -F DNSFILTER 2>/dev/null
        # 只放行去回环地址的查询（本机服务互访），其余 udp 53 一律跳 15533。
        # tcp 53 不碰：mosdns 只监听 UDP，留一条 tcp RETURN 反而会抢在别家前面造成泄漏，
        # 交回系统/别家模块处理即可。
        # 注意：不能按 uid 0 放行——Android 的 netd 本身以 root 运行，
        # 放行 root 等于放行全部系统解析，广告拦截会整体失效。
        # 先排除上游地址：自建链的跳转一旦被插到 OUTPUT 首位（或别家把它挪到
        # PEER 前面），mosdns 自己的出站查询就会在这里被 REDIRECT 回 15533 形成自环。
        # 在链内排除与链序无关，是这一层真正的兜底。
        if [ -s "$DATA/run/upstream.peers.list" ]; then
          while IFS= read -r _uip; do
            [ -n "$_uip" ] || continue
            iptables -t nat -A DNSFILTER -d "$_uip" -p udp --dport 53 -j RETURN 2>/dev/null
          done < "$DATA/run/upstream.peers.list"
        fi
        iptables -t nat -A DNSFILTER -d 127.0.0.0/8 -j RETURN
        iptables -t nat -A DNSFILTER -p udp --dport 53 -j REDIRECT --to-ports 15533
        while iptables -t nat -C OUTPUT -p udp --dport 53 -j DNSFILTER >/dev/null 2>&1; do
          iptables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER 2>/dev/null || break
        done
        if [ "$AUTO_TAKEOVER" = "1" ] || [ "$FORCE_TAKEOVER" = "1" ]; then
          # 必须挂在 PEER 放行之后：插到第 1 位会压过上面的放行规则，直接自环
          # 位置按「OUTPUT 里现存的上游放行条数」实时统计，不读落盘文件：
          # peers.count 是文件写入的结果，装机或清理后可能缺失，读空按 0 就会插到第 1 位，
          # 压过 PEER 放行直接自环（v1.3.5 事故路径）。现算现用才不会因文件状态退化。
          _pc=$(iptables -t nat -S OUTPUT 2>/dev/null | grep -- '--dport 53' | grep 'udp' | grep -c -- '-j RETURN' || true)
          case "$_pc" in ''|*[!0-9]*) _pc=0 ;; esac
          iptables -t nat -I OUTPUT $((_pc + 1)) -p udp --dport 53 -j DNSFILTER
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
      log "iptables 劫持已加载 v4=1 v6=${V6STATE:-0}（上游地址已前置放行，防自环）"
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

# 巡检触发的 reload 节流（v1.3.8）
# 开机初期 netd 反复重建 dnat 链，实测 13:53:40 / 13:53:49 / 13:54:33 / 13:54:41
# 连续 4 次整轮 reload：结果虽然正确，但每次都要遍历全部链、插规则、写状态，属过度反应。
# 8 秒内的重复请求只放行第一次，避免刷日志与抖动。
load_hijack_debounced() {
  _hn=$(date +%s 2>/dev/null || echo 0)
  _hl=$(cat "$DATA/run/hijack.last" 2>/dev/null || echo 0)
  case "$_hl" in ''|*[!0-9]*) _hl=0 ;; esac
  case "$_hn" in ''|*[!0-9]*) _hn=0 ;; esac
  [ $((_hn - _hl)) -lt 8 ] && return 0
  echo "$_hn" > "$DATA/run/hijack.last" 2>/dev/null
  load_hijack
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

# DoH 上游是固定 443 端点（IP 直连：223.5.5.5 / 223.6.6.6），与系统下发 DNS 无关，
# 换 WiFi / 切移动数据不需要重建上游（v1.3.8 移除跟随系统与网络切换重建逻辑）

# 空闲判据：充电 或 息屏 才算"没人在用手机"。
# 编译要单核满载约 1 分钟，亮屏手持时开跑就是用户摸到的发热源。
# 结果缓存 10 分钟，避免 5 秒循环每次都拉 dumpsys。
idle_ok() {
  S="$DATA/run/idle.chk"
  NOW=$(date +%s 2>/dev/null); NOW=${NOW:-0}
  if [ -f "$S" ]; then
    ST=$(stat -c %Y "$S" 2>/dev/null); ST=${ST:-0}
    if [ $((NOW - ST)) -lt 600 ]; then
      grep -qx 1 "$S" 2>/dev/null && return 0
      return 1
    fi
  fi
  V=0
  dumpsys battery 2>/dev/null | grep -qE 'AC powered: true|USB powered: true|Wireless powered: true' && V=1
  if [ "$V" = "0" ]; then
    dumpsys power 2>/dev/null | grep -qE 'mWakefulness=(Asleep|Dozing)' && V=1
  fi
  echo "$V" > "$S"
  [ "$V" = "1" ]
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
  # 亮屏手持且未充电时不开跑；两个周期都等不到机会才强制跑一次，防止规则永不更新
  if ! idle_ok; then
    if [ $((NOW - LAST)) -lt $((H * 7200)) ]; then
      log "订阅已到期，但手机正在使用（亮屏未充电），延后到息屏或充电时再编译"
      return 0
    fi
    log "订阅已逾期 ${H}h×2，强制编译一次"
  fi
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
    nice -n 19 ionice -c 3 sh "$MODDIR/bin/rulec.sh" --apply >/dev/null 2>&1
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
  # 用户模板副本是升级时保留的旧文件，可能仍带 lazy_cache_ttl（未命中条目保留 24h，
  # 是 v1.3.0 内存暴涨的放大器）。这里就地清掉，保证任何旧副本升级即安全（v1.3.1）
  if grep -q 'lazy_cache_ttl' "$CONF_SRC" 2>/dev/null; then
    sed -i '/lazy_cache_ttl/d' "$CONF_SRC" 2>/dev/null
    log "已从用户模板移除 lazy_cache_ttl（v1.3.1 内存修复）"
  fi
  migrate_config_ports
  [ -f "$DATA/rules/block.txt" ] || : > "$DATA/rules/block.txt"
  [ -f "$DATA/rules/whitelist.txt" ] || : > "$DATA/rules/whitelist.txt"

  # 收集上游（最多 4 个）。上游一律走 DoH(443)，不再用明文 UDP/TCP 53：
  # 明文 53 与劫持规则抢同一五元组空间，链序被任何别家模块重建就会自环
  # （实测 UDP 自环 5~15 秒到 1.7GB；TCP 自环 17 秒到 1.3GB 并拖崩 com.android.phone）。
  # 443 与 53 没有任何交集：无论 PEER 在不在、链怎么重建，自环在协议层就不可能发生（v1.3.8）。
  UL=""
  CNT=0
  PEERS=""
  # 串联别家 DNS 服务（默认关闭：实测 gdirect 不回应本机转发，开启会解析全断）
  CHAIN_UP=""
  [ "$CHAIN_UPSTREAM" = "1" ] && CHAIN_UP=$(chain_upstream)
  if [ -n "$CHAIN_UP" ]; then
    UL="$UL        - addr: \"$CHAIN_UP\"
"
    CNT=$((CNT+1))
    log "串联既有 DNS 服务：$CHAIN_UP"
  fi

  # IP -> DoH 端点，一律 IP 直连（https://<ip>/dns-query），不用域名端点。
  # doh.pub 这类域名端点必须先 bootstrap 解析，而 bootstrap 只能走明文 53；
  # nat OUTPUT 上正挂着本模块的 53 劫持，这一次明文查询会被劫回 15533 形成自环
  # （实测 14:07 mosdns 内存 5.4GB 即由此而来）。IP 直连既无 bootstrap 也无明文 53，
  # 自环面为零（v1.3.9）。
  _doh_of() {
    case "$1" in
      223.5.5.5) echo "https://223.5.5.5/dns-query" ;;
      223.6.6.6) echo "https://223.6.6.6/dns-query" ;;
      119.29.29.29|1.2.4.8|120.53.53.53) echo "https://223.6.6.6/dns-query" ;;
      *) echo "" ;;
    esac
  }
  # $1=IP。同一端点只生成一次；PEER 放行写的是实际出站端点 IP（不是原始输入 IP）。
  _add_doh() {
    _da=$(_doh_of "$1")
    if [ -z "$_da" ]; then
      log "上游 $1 无可用 DoH 端点，已跳过（明文 53 上游会自环）"
      return 0
    fi
    case "$UL" in
      *"addr: \"$_da\""*) log "DoH 端点 $_da 已存在，跳过 $1"; return 0 ;;
    esac
    UL="$UL        - addr: \"$_da\"
          idle_timeout: 30
          enable_pipeline: true
"
    [ "$INSECURE_DOH" = "1" ] && UL="$UL          insecure_skip_verify: true
"
    _dp=$(printf '%s' "$_da" | sed -e 's|https://||' -e 's|/dns-query||')
    PEERS="$PEERS$_dp
"
    CNT=$((CNT+1))
    log "上游 DoH：$1 -> $_da"
  }

  if [ -f "$DATA/config/upstream.txt" ]; then
    while IFS= read -r L || [ -n "$L" ]; do
      L=$(printf '%s' "$L" | tr -d '\r ')
      [ -z "$L" ] && continue
      case "$L" in \#*) continue ;; esac
      # system 关键字：系统下发的是运营商/路由器 DNS，均不支持 DoH。
      # DoH 模式下改用内置池，保证「跟随系统」这条路径也不会生成明文 53 上游。
      if [ "$L" = "system" ]; then
        log "跟随系统：系统 DNS 不支持 DoH，改用内置 DoH 池 223.5.5.5 / 223.6.6.6"
        _add_doh 223.5.5.5
        _add_doh 223.6.6.6
        continue
      fi
      # 兼容历史写法 udp:// tcp:// 裸 IP IP:port，只取其中的 IP
      _pip=$(printf '%s' "$L" | sed -n 's#^[a-zA-Z]*://\([0-9][0-9.]*\)[:/].*#\1#p')
      [ -z "$_pip" ] && _pip=$(printf '%s' "$L" | sed -n 's#^\([0-9][0-9.]*\)[:/].*#\1#p')
      [ -z "$_pip" ] && _pip=$(printf '%s' "$L" | sed -n 's#^\([0-9][0-9.]*\)$#\1#p')
      if [ -z "$_pip" ]; then
        log "上游 $L 不是字面 IP，DoH 需要固定端点，已跳过"
        continue
      fi
      _add_doh "$_pip"
      [ "$CNT" -ge 4 ] && break
    done < "$DATA/config/upstream.txt"
  fi

  # 端点不足 2 个时补齐内置池：单端点一旦 4xx 或网络抖动就整机解析失败。
  # 宁可多一个备用 DoH，也绝不退回明文 53 上游（明文 53 = 自环）。
  if [ "$CNT" -lt 2 ]; then
    log "DoH 端点不足 2 个（当前 $CNT），补齐内置池 223.5.5.5 / 223.6.6.6"
    _add_doh 223.5.5.5
    _add_doh 223.6.6.6
  fi

  LVL="warn"
  [ "$ENABLE_QUERY_LOG" = "1" ] && LVL="info"

  # 多行占位用逐行输出替换（设备无 awk，且 sed 不便插入多行）
  # 同样处理末行无换行：模板最后一行是链尾 `}`，漏读会导致配置尾部截断
  while IFS= read -r LINE || [ -n "$LINE" ]; do
    case "$LINE" in
      *__UPSTREAM_LIST__*) printf '%s\n' "$UL" ;;
      *) printf '%s\n' "$LINE" ;;
    esac
  done < "$CONF_SRC" | sed -e "s|__LEVEL__|$LVL|g" -e "s|__CONC__|$CNT|g" -e "s|__CACHE_SIZE__|${CACHE_SIZE:-65536}|g" > "$CONF_RUN"
  # DoH 上游是固定 443 端点，与网络下发的 DNS 无关，不再记录系统 DNS 指纹
  rm -f "$DATA/run/upstream.sig" 2>/dev/null
  # 落盘上游 IPv4，供防自环放行规则使用（域名型上游无法静态排除）
  printf '%s' "$PEERS" > "$DATA/run/upstream.peers" 2>/dev/null
  log "上游配置：$CNT 个"
}

# mosdns 是否在 15533 上同时开了 TCP。config 的 listen 是裸地址，正常是 UDP+TCP 双协议；
# 但进程半启动或资源紧张时可能只留下 UDP（实测 pid 11770 就是这种状态）。
# TCP 没开的时候绝不能劫 tcp 53：那会把 TCP DNS 指到一个没有监听的门上。
mosdns_tcp_alive() {
  ss -ltn 2>/dev/null | grep -q '127.0.0.1:15533'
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
  # mosdns 是静态编译的 Go 程序，默认读 /etc/ssl/certs；Android 没有该路径，
  # 不指定证书目录时所有 DoH 上游都会 x509 验证失败（实测：unknown authority）。
  # 指向系统证书目录（146 张根证书）后 DoH 正常（v1.3.8）
  if [ -d /system/etc/security/cacerts ]; then
    SSL_CERT_DIR=/system/etc/security/cacerts \
      "$MODDIR/bin/mosdns" start -c "$CONF_RUN" -d "$DATA/run" >/dev/null 2>&1 &
  else
    log "系统证书目录 /system/etc/security/cacerts 不存在，DoH 证书验证会失败（可开 INSECURE_DOH）"
    "$MODDIR/bin/mosdns" start -c "$CONF_RUN" -d "$DATA/run" >/dev/null 2>&1 &
  fi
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

# 独立内存守护（1 秒粒度，v1.3.8）
# 主循环巡检是 5 秒一轮，而自环实测 5 秒就能把 RSS 推到 600MB、17 秒到 1.3GB，
# 5 秒采样天生慢一拍（事故当天 1.7GB 就是在两次采样之间涨完的）。
# 这里单开一个 1 秒粒度的子进程，超 256MB 直接 SIGKILL 再摘劫持。
# 必须用 SIGKILL：自环中的 mosdns 不处理 SIGTERM（实测 kill 发 TERM 无效，RSS 继续涨）。
mem_guard_loop() {
  while [ -f "$MODDIR/service.sh" ]; do
    sleep 1
    _gp=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
    [ -n "$_gp" ] || continue
    kill -0 "$_gp" 2>/dev/null || continue
    _gr=$(awk '/VmRSS/{print $2}' "/proc/$_gp/status" 2>/dev/null)
    [ -n "$_gr" ] || continue
    [ "$_gr" -gt 262144 ] || continue
    log "内存守护(1s)：mosdns RSS ${_gr}kB 超 256MB → SIGKILL + 摘劫持"
    fw_clean
    kill -9 "$_gp" 2>/dev/null
    echo "$_gr" > "$DATA/run/rss-tripped" 2>/dev/null
    write_state
  done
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
  # 进程级重新启动视为一次新的机会：清掉上一轮内存守护留下的停用标记（v1.3.3）
  rm -f "$DATA/run/rss-tripped" 2>/dev/null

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

  # 骨架动态检测打点：写 /data/adb/<id>/run（模块目录升级会整体替换，不能放那里）
  mkdir -p "$DATA/run" 2>/dev/null
  echo "start" > "$DATA/run/svc.start" 2>/dev/null

  # 首次规则编译（后台）
  if [ ! -s "$DATA/rules/block.txt" ] && [ -x "$MODDIR/bin/rulec.sh" ]; then
    ( nice -n 19 ionice -c 3 sh "$MODDIR/bin/rulec.sh" --apply >/dev/null 2>&1 ) &
  fi

  echo "$SELFPID" > "$DATA/run/watchdog.pid"
  # 独立 1 秒内存守护：与 5 秒主循环解耦，超 256MB 直接 SIGKILL（v1.3.8）
  mem_guard_loop &
  rm -rf "$LOCKD"
  # 初始化完成、进入常驻巡检：写结束标记，verify.ps1 据此判定 service 阶段完整执行过
  echo "ready 0" > "$DATA/run/svc.end" 2>/dev/null
  LOOP=0
  BAD=0        # 连续无应答次数
  FOOPEN=0     # 1 = 已因 DNS 假死临时摘掉劫持
  PID_LAST=""  # 上轮 mosdns pid，变化即视为重载/重启
  while [ -f "$MODDIR/service.sh" ]; do
    sleep 5
    LOOP=$((LOOP+1))
    # 每 60 秒检查一次网络下发的 DNS 是否变化（换 WiFi / 切移动数据）
    if [ $((LOOP % 12)) -eq 0 ]; then
      check_sub_update
      cleanup_stale_jobs
    fi
    # pid 变化（rulec 重载/正常重启）时重置计数，避免重载窗口被误判成故障
    PID_NOW=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
    if [ "$PID_NOW" != "$PID_LAST" ]; then
      BAD=0
      PID_LAST=$PID_NOW
    fi
    # 内存守护（主循环兜底层）：独立 1 秒守护已在跑，这里再留一道 5 秒兜底，
    # 防子进程被意外杀掉（面板重启、异常退出）。超 256MB：先摘劫持保住上网，
    # 再 SIGKILL（TERM 对自环中的 mosdns 无效），落标记阻止看门狗自动重启。
    if [ -n "$PID_NOW" ] && kill -0 "$PID_NOW" 2>/dev/null; then
      MOS_RSS=$(awk '/VmRSS/{print $2}' "/proc/$PID_NOW/status" 2>/dev/null)
      if [ -n "$MOS_RSS" ] && [ "$MOS_RSS" -gt 262144 ]; then
        log "mosdns 内存 ${MOS_RSS}kB 超过 256MB，判定异常：摘劫持 + SIGKILL，不再自动重启"
        fw_clean
        FOOPEN=1
        kill -9 "$PID_NOW" 2>/dev/null
        rm -f "$DATA/run/mosdns.pid"
        echo "$MOS_RSS" > "$DATA/run/rss-tripped" 2>/dev/null
        write_state
        PID_NOW=""
        PID_LAST=""
        BAD=0
      fi
    fi
    # 每轮探一次：本机 15533 是否真的能应答（进程假死时劫持必须摘掉，否则全机断网）
    if [ "$HIJACK_ENABLE" = "1" ] && [ "$FW" != "none" ] && [ -n "$PID_NOW" ] && kill -0 "$PID_NOW" 2>/dev/null; then
      # nc -u 无连接，偶发丢回包（实测单探约一半误报），失败立即复测一次，避免误摘劫持
      if probe_local || probe_local; then
        BAD=0
        if [ "$FOOPEN" = "1" ]; then
          log "DNS 已恢复应答，重新接管劫持"
          FOOPEN=0
          load_hijack
          write_state
        fi
      else
        BAD=$((BAD+1))
        # 单次无应答多半是 nc -u 丢包，连续两次才值得记日志和摘劫持
        [ "$BAD" -ge 2 ] && log "DNS 探测无应答（连续 $BAD 次）"
        if [ "$BAD" -ge 2 ] && [ "$FOOPEN" = "0" ]; then
          log "DNS 连续 $BAD 次无应答，fail-open 摘掉劫持（退回系统 DNS，防全机断网）"
          fw_clean
          FOOPEN=1
          write_state
        fi
      fi
    fi
    if ! fw_active && [ "$HIJACK_ENABLE" = "1" ] && [ "$FOOPEN" = "0" ]; then
      load_hijack_debounced
      write_state
    fi
    # 别家链被重建会冲掉我们插的那两条，每轮补回（只补自己，不动别家）
    if [ "$HIJACK_ENABLE" = "1" ] && [ "$FW" = "iptables" ] && [ "$FOOPEN" = "0" ]; then
      CHS2=$(detect_hijack_chains)
      if [ -n "$CHS2" ]; then
        # 串联模式下保持单份：别家链在场时摘掉可能残留的自建链挂载
        while iptables -t nat -C OUTPUT -p udp --dport 53 -j DNSFILTER >/dev/null 2>&1; do
          iptables -t nat -D OUTPUT -p udp --dport 53 -j DNSFILTER 2>/dev/null || break
        done
        # 别家链被重建会冲掉或前移我们的规则：只要 53 的第一条重定向不是 15533，立即重排
        # 只看「53 的重定向」规则：链首那批 -d 指定 IP 的 RETURN 属放行，不算抢入口
        # 逐链检查：WiFi 链与移动数据链各自独立重建，不能只看一条就判定"全都正常"
        _need=0
        for CH2 in $CHS2; do
          [ "$CH2" = "OUTPUT" ] && continue
          FIRST53=$(iptables -t nat -S "$CH2" 2>/dev/null | awk '/--dport 53/ && /REDIRECT/ {print; exit}')
          case "$FIRST53" in
            *"to-ports 15533"*) : ;;
            *) _need=1 ;;
          esac
        done
        [ "$_need" = "1" ] && load_hijack_debounced
      fi
    fi
    PID=$(cat "$DATA/run/mosdns.pid" 2>/dev/null)
    if [ -f "$DATA/run/rss-tripped" ]; then
      # 内存守护已触发：保持停用状态，绝不自动重启（否则同一缺陷会反复把设备拖死）
      :
    elif [ -z "$PID" ] || ! kill -0 "$PID" 2>/dev/null; then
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
