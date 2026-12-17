#!/system/bin/sh
# DNS Filter - WebUI 后端唯一入口
# 用法：api.sh <action> [args]
# 输出：单行 JSON  {"ok":true,"data":...} 或 {"ok":false,"msg":"..."}
# 安全：case 白名单分派，无通用命令执行，文本走 base64，写盘原子替换

DATA=/data/adb/dns-filter
CFG=$DATA/config
RUL=$DATA/rules
RUN=$DATA/run
MODDIR=${0%/*}/..
LOG=/data/adb/dns-filter/log/dns-filter.log
# 版本号必须去 CR：module.prop 若是 CRLF，裸 \r 会进 JSON 字符串，浏览器 JSON.parse 直接失败（表现为“返回格式异常”）
VER=$(sed -n 's/^version=//p' "$MODDIR/module.prop" 2>/dev/null | head -1 | tr -d '\r')
[ -n "$VER" ] || VER="-"

umask 022   # 缓冲与临时文件一律 644，不要 666
mkdir -p "$RUN/blob" "$RUL"

# ---------- 工具 ----------
# jstr：转义反斜杠/引号，并把所有控制字符（\r \n \t）替换成空格，保证输出是单行合法 JSON
jstr() { printf '%s' "$1" | tr -d '\r' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\n\t' '  '; }
json_ok()  { printf '{"ok":true,"data":%s}\n' "$1"; }
json_err() { printf '{"ok":false,"msg":"%s"}\n' "$(jstr "$1")"; }

b64d() {
  if command -v busybox >/dev/null 2>&1; then busybox base64 -d 2>/dev/null
  else base64 -d 2>/dev/null; fi
}
b64e() {
  if command -v busybox >/dev/null 2>&1; then busybox base64 2>/dev/null | tr -d '\n'
  else base64 2>/dev/null | tr -d '\n'; fi
}

cfg_get() {  # cfg_get KEY
  [ -f "$CFG/switches.conf" ] || { echo 0; return; }
  V=$(grep -E "^$1=" "$CFG/switches.conf" 2>/dev/null | head -n1 | cut -d= -f2 | tr -d '\r ')
  [ -z "$V" ] && V=0
  echo "$V"
}

valid_id() { echo "$1" | grep -qE '^[A-Za-z0-9]{1,32}$'; }
valid_int() { echo "$1" | grep -qE '^[0-9]{1,6}$'; }

# ---------- 状态 ----------
do_status() {
  MOS=0
  PID=$(cat "$RUN/mosdns.pid" 2>/dev/null)
  [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && MOS=1

  # 劫持状态以 state.json 为准：实际以 iptables 串联为主，只看 nft 会永远显示 0
  HJ=0
  if [ -f "$RUN/state.json" ]; then
    HJ=$(sed -n 's/.*"hijack":\([0-9][0-9]*\).*/\1/p' "$RUN/state.json" 2>/dev/null | head -1)
    [ -z "$HJ" ] && HJ=0
  else
    nft list table inet dnsfilter >/dev/null 2>&1 && HJ=1
  fi

  BC=0; WC=0; RC=0; MC=0
  [ -f "$RUL/block.txt" ] && BC=$(grep -c '' "$RUL/block.txt" 2>/dev/null)
  [ -f "$RUL/whitelist.txt" ] && WC=$(grep -c '' "$RUL/whitelist.txt" 2>/dev/null)
  [ -f "$RUL/rejects.log" ] && RC=$(grep -c '' "$RUL/rejects.log" 2>/dev/null)
  [ -f "$CFG/manual_rules.txt" ] && MC=$(grep -vcE '^[[:space:]]*$|^[!#]' "$CFG/manual_rules.txt" 2>/dev/null)

  SC=0
  [ -f "$CFG/sub_list.txt" ] && SC=$(grep -vcE '^[[:space:]]*$|^#' "$CFG/sub_list.txt" 2>/dev/null)

  UPD="-"
  [ -f "$RUL/block.txt" ] && UPD=$(date -r "$RUL/block.txt" '+%Y-%m-%d %H:%M' 2>/dev/null || echo "-")

  # 最近一次订阅拉取结果：失败数 > 0 时面板提示「规则可能为旧缓存」
  SUBOK=0; SUBFAIL=0; SUBTIME="-"
  if [ -f "$RUN/sub.stat" ]; then
    SUBTIME=$(cut -d'|' -f1 "$RUN/sub.stat" 2>/dev/null)
    SUBOK=$(cut -d'|' -f2 "$RUN/sub.stat" 2>/dev/null)
    SUBFAIL=$(cut -d'|' -f3 "$RUN/sub.stat" 2>/dev/null)
    [ -z "$SUBTIME" ] && SUBTIME="-"
    case "$SUBOK" in ''|*[!0-9]*) SUBOK=0 ;; esac
    case "$SUBFAIL" in ''|*[!0-9]*) SUBFAIL=0 ;; esac
  fi

  # v6 三态：off=开关关；on-unavailable=开了但没有生效规则（如 ip6tables 不可用）；on-active=规则在位
  if [ "${HIJACK_V6:-0}" != "1" ]; then
    V6OK=0; V6ST="off"
  elif ip6tables -t nat -S 2>/dev/null | grep -q 'to-ports 15533'; then
    V6OK=1; V6ST="on-active"
  else
    V6OK=0; V6ST="on-unavailable"
  fi

  CONFLICT=""
  [ -f "$RUN/state.json" ] && CONFLICT=$(sed -n 's/.*"conflict":"\([^"]*\)".*/\1/p' "$RUN/state.json" 2>/dev/null)

  printf '{"ok":true,"data":{"ver":"%s","mosdns":%s,"hijack":%s,"conflict":"%s","block":%s,"whitelist":%s,"rejects":%s,"manual":%s,"subs":%s,"updated":"%s","v6":"%s","v6ok":%s,"subok":%s,"subfail":%s,"subtime":"%s","sw":{"v6":%s,"doh_block":%s,"query_log":%s,"regex":%s,"strict":%s,"hours":%s,"auto_update":%s,"whitelist":%s,"blacklist":%s}}}\n' \
    "$VER" "$MOS" "$HJ" "$(jstr "$CONFLICT")" "${BC:-0}" "${WC:-0}" "${RC:-0}" "${MC:-0}" "${SC:-0}" "$(jstr "$UPD")" "$V6ST" "$V6OK" \
    "$SUBOK" "$SUBFAIL" "$(jstr "$SUBTIME")" \
    "${HIJACK_V6:-0}" "${HIJACK_DOH:-0}" "${HIJACK_LOG:-0}" "${HIJACK_RE:-0}" "${HIJACK_ST:-0}" "${HIJACK_HR:-0}" \
    "${HIJACK_AU:-1}" "${HIJACK_WL:-1}" "${HIJACK_BL:-1}"
}

# 状态里开关值单独取，避免污染
read_sw() {
  HIJACK_V6=$(cfg_get ENABLE_V6_HIJACK)
  HIJACK_DOH=$(cfg_get ENABLE_DOH_BLOCK)
  HIJACK_LOG=$(cfg_get ENABLE_QUERY_LOG)
  HIJACK_RE=$(cfg_get ENABLE_REGEX)
  HIJACK_ST=$(cfg_get STRICT_RULES)
  HIJACK_HR=$(cfg_get SUB_UPDATE_HOURS)
  HIJACK_AU=$(cfg_get SUB_AUTO_UPDATE)
  HIJACK_WL=$(cfg_get WL_ENABLE)
  HIJACK_BL=$(cfg_get BL_ENABLE)
}

# ---------- 订阅 ----------
do_sub_list() {
  [ -f "$CFG/sub_list.txt" ] || { json_ok '[]'; return; }
  OUT="["; SEP=""; I=0
  while IFS= read -r LINE; do
    I=$((I+1))
    L=$(echo "$LINE" | tr -d '\r')
    case "$L" in ''|\#*) continue ;; esac
    N=$(echo "$L" | cut -d'|' -f1)
    U=$(echo "$L" | cut -d'|' -f2)
    E=$(echo "$L" | cut -d'|' -f3)
    [ -z "$E" ] && E=1
    CNT="-"
    [ -f "$RUN/sub/$((I-1)).list" ] && CNT=$(grep -c '' "$RUN/sub/$((I-1)).list" 2>/dev/null || echo "-")
    OUT="$OUT$SEP{\"idx\":$I,\"name\":\"$(jstr "$N")\",\"url\":\"$(jstr "$U")\",\"on\":$E,\"count\":\"$CNT\"}"
    SEP=","
  done < "$CFG/sub_list.txt"
  OUT="$OUT]"
  json_ok "$OUT"
}

do_sub_add() {
  RAW=$(printf '%s' "$1" | b64d)
  NAME=$(printf '%s' "$RAW" | cut -d'|' -f1 | tr -d '\r\n' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
  URL=$(printf '%s' "$RAW" | cut -d'|' -f2 | tr -d '\r\n[:space:]')
  [ -z "$URL" ] && URL="$NAME" && NAME="订阅"
  case "$URL" in http://*|https://*) ;; *) json_err "只支持 http/https 链接"; return ;; esac
  # URL 里带 | 会破坏 sub_list 的三段式结构（名字|链接|开关），直接剔除
  URL=$(printf '%s' "$URL" | tr -d '|')
  [ ${#URL} -gt 1024 ] && { json_err "URL 过长"; return; }
  printf '%s|%s|1\n' "$(printf '%s' "$NAME" | tr '|' ' ')" "$URL" >> "$CFG/sub_list.txt"
  json_ok '{"added":1}'
}

do_sub_del() {
  valid_int "$1" || { json_err "参数非法"; return; }
  [ "$1" -ge 1 ] || { json_err "参数非法"; return; }
  [ -f "$CFG/sub_list.txt" ] || { json_err "订阅列表为空"; return; }
  [ -n "$(sed -n "${1}p" "$CFG/sub_list.txt" 2>/dev/null)" ] || { json_err "该行不存在"; return; }
  T="$CFG/.sub.tmp"
  # sed 删除失败（例如越界/异常地址）时不能把空文件盖回去，否则整张订阅表会被清空
  sed "${1}d" "$CFG/sub_list.txt" > "$T" 2>/dev/null || { rm -f "$T"; json_err "删除失败"; return; }
  [ -s "$T" ] || [ "$(grep -c '' "$CFG/sub_list.txt")" -le 1 ] || { rm -f "$T"; json_err "删除失败"; return; }
  mv -f "$T" "$CFG/sub_list.txt"
  json_ok '{"deleted":1}'
}

do_sub_toggle() {
  valid_int "$1" || { json_err "参数非法"; return; }
  [ "$1" -ge 1 ] || { json_err "参数非法"; return; }
  L=$(sed -n "${1}p" "$CFG/sub_list.txt" 2>/dev/null)
  [ -z "$L" ] && { json_err "该行不存在"; return; }
  N=$(printf '%s' "$L" | cut -d'|' -f1)
  U=$(printf '%s' "$L" | cut -d'|' -f2)
  E=$(printf '%s' "$L" | cut -d'|' -f3 | tr -d '\r ')
  if [ "$E" = "0" ]; then NE=1; else NE=0; fi
  T="$CFG/.sub.tmp"
  {
    sed -n "1,$(( $1 - 1 ))p" "$CFG/sub_list.txt" 2>/dev/null
    printf '%s|%s|%s\n' "$N" "$U" "$NE"
    sed -n "$(( $1 + 1 )),\$p" "$CFG/sub_list.txt" 2>/dev/null
  } > "$T" && mv -f "$T" "$CFG/sub_list.txt"
  json_ok '{"toggled":1}'
}

# ---------- 异步任务 ----------
new_job() {  # new_job <script> [args...]
  ID=$(date +%s)$((RANDOM % 100))
  SCRIPT=$1; shift
  printf '{"state":"running","msg":"已开始","t":"%s"}\n' "$(date '+%Y-%m-%d %H:%M:%S')" > "$RUN/job-$ID.json"
  nohup sh "$SCRIPT" "$@" --job "$ID" >/dev/null 2>&1 &
  json_ok "{\"job\":\"$ID\"}"
}

do_job_status() {
  valid_id "$1" || { json_err "任务ID非法"; return; }
  F="$RUN/job-$1.json"
  if [ ! -f "$F" ]; then printf '{"ok":true,"data":{"state":"none"}}\n'; return; fi
  # 任务文件是裸对象，必须补 ok/data 外壳，否则前端 r.data 永远 undefined，保存后空转到超时
  J=$(cat "$F" 2>/dev/null)
  case "$J" in
    "{"*"}") printf '{"ok":true,"data":%s}\n' "$J" ;;
    *) json_err "任务状态文件暂无有效内容" ;;
  esac
}

do_apply()   { new_job "$MODDIR/bin/rulec.sh" --apply; }
do_update()  { new_job "$MODDIR/bin/rulec.sh" --apply; }
do_recompile() { new_job "$MODDIR/bin/rulec.sh" --recompile; }

do_sub_test() {
  valid_int "$1" || { json_err "参数非法"; return; }
  URL=$(sed -n "${1}p" "$CFG/sub_list.txt" | tr -d '\r' | cut -d'|' -f2)
  case "$URL" in http://*|https://*) ;; *) json_err "该行没有有效URL"; return ;; esac
  if command -v curl >/dev/null 2>&1; then
    CODE=$(curl -sSL -m 8 -o /dev/null -w '%{http_code}' "$URL" 2>/dev/null)
  else
    CODE=000
    wget -q -T 8 --spider "$URL" 2>/dev/null && CODE=200
  fi
  json_ok "{\"http\":\"$(jstr "$CODE")\"}"
}

# ---------- 文本读取（分页 base64） ----------
do_manual_get() {
  OFF=${1:-1}; LIM=${2:-200}
  valid_int "$OFF" || OFF=1; valid_int "$LIM" || LIM=200
  [ "$LIM" -gt 500 ] && LIM=500
  F="$CFG/manual_rules.txt"
  TOT=0; [ -f "$F" ] && TOT=$(grep -c '' "$F" 2>/dev/null)
  B=$(sed -n "${OFF},$((OFF+LIM-1))p" "$F" 2>/dev/null | b64e)
  json_ok "{\"total\":${TOT:-0},\"offset\":$OFF,\"b64\":\"$B\"}"
}

do_whitelist_get() {
  F="$CFG/whitelist.txt"
  TOT=0; [ -f "$F" ] && TOT=$(grep -c '' "$F" 2>/dev/null)
  B=$(cat "$F" 2>/dev/null | b64e)
  json_ok "{\"total\":${TOT:-0},\"b64\":\"$B\"}"
}

# ---------- 分块上传 ----------
do_blob_begin() {
  ID=$(date +%s)$((RANDOM % 100))
  : > "$RUN/blob/$ID.b64"
  json_ok "{\"id\":\"$ID\"}"
}

do_blob_add() {
  valid_id "$1" || { json_err "非法缓冲ID"; return; }
  F="$RUN/blob/$1.b64"
  [ -f "$F" ] || { json_err "缓冲不存在"; return; }
  printf '%s' "$2" >> "$F"
  SZ=$(stat -c %s "$F" 2>/dev/null || echo 0)
  [ "$SZ" -gt 2097152 ] && { rm -f "$F"; json_err "内容超过 2MB"; return; }
  json_ok "{\"size\":$SZ}"
}

do_blob_save() {
  valid_id "$1" || { json_err "非法缓冲ID"; return; }
  case "$2" in manual|whitelist|upstream) ;; *) json_err "目标非法"; return ;; esac
  SRC="$RUN/blob/$1.b64"
  [ -f "$SRC" ] || { json_err "缓冲不存在"; return; }
  case "$2" in
    manual) DST="$CFG/manual_rules.txt" ;;
    whitelist) DST="$CFG/whitelist.txt" ;;
    upstream) DST="$CFG/upstream.txt" ;;
  esac
  T="$DST.tmp"
  if [ "$2" = "upstream" ]; then
    # 上游只允许协议地址或 IP，最多 4 行，防注入多行命令
    b64d < "$SRC" | tr -d '\r' \
      | grep -E '^[[:space:]]*(https?|tls|quic|udp)://|^[[:space:]]*[0-9a-fA-F:.]+[[:space:]]*$|^[[:space:]]*system[[:space:]]*$' \
      | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | head -n 4 > "$T" 2>/dev/null
    [ -s "$T" ] || { rm -f "$SRC" "$T"; json_err "上游地址格式不合法"; return; }
  else
    b64d < "$SRC" | tr -d '\r' > "$T" 2>/dev/null
  fi
  rm -f "$SRC"
  # 注意：不能叫 LINES —— 安卓 sh 是 mksh，LINES 是终端行数的特殊变量，赋值不生效（永远回 24）
  NC=$(grep -c '' "$T" 2>/dev/null)
  chmod 644 "$T" 2>/dev/null
  mv -f "$T" "$DST"
  json_ok "{\"saved\":1,\"lines\":${NC:-0}}"
}

do_upstream_get() {
  F="$CFG/upstream.txt"
  B=""
  [ -f "$F" ] && B=$(grep -vE '^[[:space:]]*(#|$)' "$F" 2>/dev/null | tr -d '\r' | b64e)
  SYS=$(dumpsys connectivity 2>/dev/null | grep -o 'DnsAddresses: \[[^]]*\]' | head -n1 \
      | sed 's/DnsAddresses: \[//;s/\]//' | tr ',' '\n' \
      | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s|^/||;s/%[A-Za-z0-9_.-]*$//' \
      | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | grep -v '^127\.' | head -n 2 | tr '\n' ' ')
  json_ok "{\"b64\":\"$B\",\"sys\":\"$(jstr "$SYS")\"}"
}

do_blob_cancel() {
  valid_id "$1" && rm -f "$RUN/blob/$1.b64"
  json_ok '{"canceled":1}'
}

# ---------- 开关 ----------
do_config_get() {
  read_sw
  if [ "${HIJACK_V6:-0}" != "1" ]; then
    V6OK=0; V6ST="off"
  elif ip6tables -t nat -S 2>/dev/null | grep -q 'to-ports 15533'; then
    V6OK=1; V6ST="on-active"
  else
    V6OK=0; V6ST="on-unavailable"
  fi
  json_ok "{\"v6\":$HIJACK_V6,\"v6_state\":\"$V6ST\",\"doh_block\":$HIJACK_DOH,\"query_log\":$HIJACK_LOG,\"regex\":$HIJACK_RE,\"strict\":$HIJACK_ST,\"hours\":${HIJACK_HR:-6},\"auto_update\":${HIJACK_AU:-1},\"whitelist\":${HIJACK_WL:-1},\"blacklist\":${HIJACK_BL:-1},\"v6ok\":$V6OK}"
}

do_config_set() {
  K="$1"; V="$2"
  echo "$V" | grep -qE '^[0-9]{1,6}$' || { json_err "值必须是数字"; return; }
  case "$K" in
    v6) KEY=ENABLE_V6_HIJACK ;;
    doh_block) KEY=ENABLE_DOH_BLOCK ;;
    query_log) KEY=ENABLE_QUERY_LOG ;;
    regex) KEY=ENABLE_REGEX ;;
    strict) KEY=STRICT_RULES ;;
    auto_update) KEY=SUB_AUTO_UPDATE ;;
    whitelist) KEY=WL_ENABLE ;;
    blacklist) KEY=BL_ENABLE ;;
    hours)
      KEY=SUB_UPDATE_HOURS
      if [ "$V" -lt 1 ] || [ "$V" -gt 720 ]; then json_err "周期需在 1-720 小时之间"; return; fi
      ;;
    *) json_err "未知开关"; return ;;
  esac
  if [ "$KEY" != "SUB_UPDATE_HOURS" ]; then
    { [ "$V" = "0" ] || [ "$V" = "1" ]; } || { json_err "开关只能是 0 或 1"; return; }
  fi
  T="$CFG/.sw.tmp"
  if grep -q "^$KEY=" "$CFG/switches.conf" 2>/dev/null; then
    sed "s|^$KEY=.*|$KEY=$V|" "$CFG/switches.conf" > "$T" 2>/dev/null
  else
    { cat "$CFG/switches.conf" 2>/dev/null; echo "$KEY=$V"; } > "$T"
  fi
  mv -f "$T" "$CFG/switches.conf"
  json_ok '{"set":1}'
}

# ---------- 日志 ----------
do_log_tail() {
  N=${2:-200}
  valid_int "$N" || N=200
  [ "$N" -gt 500 ] && N=500
  case "$1" in
    rejects) F="$RUL/rejects.log" ;;
    *) F="$DATA/log/dns-filter.log" ;;
  esac
  [ -f "$F" ] || { json_ok '{"text":""}'; return; }
  TXT=$(tail -n "$N" "$F" 2>/dev/null | b64e)
  json_ok "{\"b64\":\"$TXT\"}"
}

# ---------- 面板前端自报错（只写日志，不改任何状态） ----------
do_ui_log() {
  L="$RUN/ui-error.log"
  A=$(printf '%s' "$1" | tr -d '\r\n' | cut -c1-40)
  M=$(printf '%s' "$2" | tr -d '\r\n' | cut -c1-300)
  # 空占位统一成可读标记，并补 UA，避免再出现「act=- msg=-」这种无从定位的记录
  [ -z "$A" ] && A="(空act)"
  [ "$A" = "-" ] && A="(空act)"
  [ -z "$M" ] && M="(空msg)"
  [ "$M" = "-" ] && M="(空msg)"
  UA=$(printf '%s' "${HTTP_USER_AGENT:-none}" | tr -d '\r\n' | cut -c1-40)
  printf '%s act=%s ua=%s msg=%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$A" "$UA" "$M" >> "$L" 2>/dev/null
  tail -n 40 "$L" > "$RUN/.ui.tmp" 2>/dev/null && mv -f "$RUN/.ui.tmp" "$L" 2>/dev/null
  json_ok '{"logged":1}'
}

# ---------- 分派 ----------
read_sw
case "$1" in
  status)        do_status ;;
  sub.list)      do_sub_list ;;
  sub.add)       do_sub_add "$2" ;;
  sub.del)       do_sub_del "$2" ;;
  sub.toggle)    do_sub_toggle "$2" ;;
  sub.test)      do_sub_test "$2" ;;
  apply)         do_apply ;;
  update)        do_update ;;
  recompile)     do_recompile ;;
  job.status)    do_job_status "$2" ;;
  manual.get)    do_manual_get "$2" "$3" ;;
  whitelist.get) do_whitelist_get ;;
  upstream.get)  do_upstream_get ;;
  blob.begin)    do_blob_begin ;;
  blob.add)      do_blob_add "$2" "$3" ;;
  blob.save)     do_blob_save "$2" "$3" ;;
  blob.cancel)   do_blob_cancel "$2" ;;
  config.get)    do_config_get ;;
  config.set)    do_config_set "$2" "$3" ;;
  log.tail)      do_log_tail "$2" "$3" ;;
  version)       json_ok "{\"ver\":\"$VER\"}" ;;
  ui.log)        do_ui_log "$2" "$3" ;;
  *)             printf '{"ok":false,"msg":"unknown action"}\n'; exit 2 ;;
esac
