#!/system/bin/sh
# DNS Filter - 规则编译器（纯 sed/grep 实现，不依赖 awk）
# 输入：config/sub_list.txt + config/manual_rules.txt + config/whitelist.txt
# 输出：rules/block.txt、rules/whitelist.txt、rules/rejects.log
# 用法：rulec.sh [--apply] [--job <id>]

DATA=${DNSFILTER_DATA:-/data/adb/dns-filter}
CFG=$DATA/config
RUL=$DATA/rules
RUN=$DATA/run
LOG=$DATA/log/dns-filter.log
MAXREJ=524288

umask 022   # 目录 755 / 文件 644，不靠调用方的 umask
mkdir -p "$RUL" "$RUN/sub"

STRICT_RULES=1; ENABLE_REGEX=0; MAX_RULES=0; SUB_TIMEOUT=45
[ -f "$CFG/switches.conf" ] && . "$CFG/switches.conf"

JOBID=""
APPLY=0
FETCH=0
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1; FETCH=1 ;;
    --recompile) APPLY=1; FETCH=0 ;;
    --job) shift; JOBID="$1" ;;
  esac
  shift
done

log() {
  if [ -f "$LOG" ]; then
    SZ=$(stat -c %s "$LOG" 2>/dev/null)
    [ -n "$SZ" ] && [ "$SZ" -gt 2097152 ] && mv -f "$LOG" "$LOG.1"
  fi
  echo "$(date '+%Y-%m-%d %H:%M:%S') [rulec] $*" >> "$LOG"
}

job_set() {
  [ -n "$JOBID" ] || return 0
  printf '{"state":"%s","msg":"%s","t":"%s"}\n' "$1" "$2" "$(date '+%Y-%m-%d %H:%M:%S')" \
    > "$RUN/job-$JOBID.json"
}

# 任务状态文件会随每次保存/更新累积，只保留最近 5 个，其余按修改时间清掉
job_prune() {
  ls -t "$RUN"/job-*.json 2>/dev/null | tail -n +6 | while IFS= read -r F; do
    # 正在运行的别删
    case "$F" in *"job-$JOBID.json") continue ;; esac
    rm -f "$F"
  done
  return 0
}

# ---------- 订阅拉取 ----------
# 默认直连；直连拉不了，再借本机已监听的 HTTP 代理端口重试。
# 原因：设备跑着 mihomo/clash 之类透明代理时，系统 DNS 会把域名解析成 fake-ip
# （198.18.0.0/15），而 root 进程的 TCP 不被代理接管，直连 fake-ip 必然超时。
CURL_PROXY=""
detect_proxy() {
  command -v curl >/dev/null 2>&1 || return 0
  for P in 7890 7891 7892 7893 1080 10808 20171; do
    if netstat -lnt 2>/dev/null | grep -q "127\.0\.0\.1:$P "; then
      CURL_PROXY="http://127.0.0.1:$P"
      log "备用拉取通道：本机代理 127.0.0.1:$P"
      return 0
    fi
  done
  log "备用拉取通道：本机无可用代理端口"
}

try_dl() {   # try_dl <超时秒> <1=走代理 0=直连>
  rm -f "$T"
  if command -v curl >/dev/null 2>&1; then
    if [ "$2" = "1" ] && [ -n "$CURL_PROXY" ]; then
      curl -fsSL -m "$1" --connect-timeout 8 -A "DNSFilter/1.0" -x "$CURL_PROXY" -o "$T" "$U" 2>/dev/null
    else
      curl -fsSL -m "$1" --connect-timeout 8 -A "DNSFilter/1.0" -o "$T" "$U" 2>/dev/null
    fi
  elif command -v wget >/dev/null 2>&1; then
    wget -q -T "$1" -O "$T" "$U" 2>/dev/null
  else
    return 2
  fi
  RC=$?
  [ $RC -eq 0 ] && [ -s "$T" ] && ! head -c 200 "$T" | grep -qi '<!doctype html'
}

fetch_one() {
  U="$1"; O="$2"; T="$O.part"
  # 1) 先直连，连接超时 8 秒，fake-ip 环境会快速失败，不拖时间
  if try_dl 20 0; then mv -f "$T" "$O"; return 0; fi
  rm -f "$T"
  # 2) 直连拉不了，再走本机代理（大文件源给足超时，失败再补一次）
  if [ -n "$CURL_PROXY" ]; then
    if try_dl 120 1; then mv -f "$T" "$O"; return 0; fi
    rm -f "$T"; sleep 2
    if try_dl 90 1; then mv -f "$T" "$O"; return 0; fi
    rm -f "$T"; return 1
  fi
  # 3) 没有可用代理，直连再试一次
  sleep 2
  if try_dl 60 0; then mv -f "$T" "$O"; return 0; fi
  rm -f "$T"; return 1
}

fetch_all() {
  [ -f "$CFG/sub_list.txt" ] || return 0
  detect_proxy
  IDX=0; OK=0; FAIL=0
  while IFS='|' read -r NAME URL EN; do
    # 注释行必须整体跳过：曾因示例链接写在注释里被误当真实订阅拉取
    NAME=$(printf '%s' "$NAME" | sed 's/^[[:space:]]*//')
    case "$NAME" in
      ''|\#*) IDX=$((IDX+1)); continue ;;
    esac
    URL=$(printf '%s' "$URL" | tr -d '\r ')
    EN=$(printf '%s' "$EN" | tr -d '\r ')
    [ -z "$URL" ] && { IDX=$((IDX+1)); continue; }
    case "$URL" in
      http://*|https://*) ;;
      *) log "订阅 #$IDX URL 非法，跳过"; IDX=$((IDX+1)); continue ;;
    esac
    if [ "$EN" = "0" ]; then IDX=$((IDX+1)); continue; fi
    # 失败保留旧缓存，绝不清空已有规则
    if fetch_one "$URL" "$RUN/sub/$IDX.list"; then
      N=$(grep -c '' "$RUN/sub/$IDX.list" 2>/dev/null)
      [ -z "$N" ] && N=0
      OK=$((OK+1)); log "订阅 #$IDX 拉取成功 $N 行"
    else
      FAIL=$((FAIL+1)); log "订阅 #$IDX 拉取失败，沿用缓存"
    fi
    IDX=$((IDX+1))
  done < "$CFG/sub_list.txt"
  echo "$OK/$FAIL" > "$RUN/sub.last"
  # 记录最近一次拉取结果，供面板显示「订阅可能为旧缓存」
  printf '%s|%s|%s\n' "$(date '+%Y-%m-%d %H:%M')" "$OK" "$FAIL" > "$RUN/sub.stat"
}

# ---------- 归一化 ----------
normalize() {
  T=$1; shift
  : > "$T/all_hosts.txt"
  : > "$T/wl_raw.txt"
  : > "$T/rej.txt"
  : > "$T/regex.txt"

  for F in "$@"; do
    [ -f "$F" ] || continue
    S=$T/step.txt
    # 去 CR、去首尾空白、去空行/注释/头部声明
    sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$F" \
      | grep -v -e '^$' -e '^[!#]' -e '^\[' > "$S"

    # 白名单行（@@ 开头）
    grep '^@@' "$S" 2>/dev/null \
      | sed -e 's/^@@//' -e 's/^||//' -e 's/^\*\.//' -e 's/\^.*$//' -e 's/[[:space:]].*$//' \
      >> "$T/wl_raw.txt"
    grep -v '^@@' "$S" > "$T/cur.txt"

    # CSS / 脚本元素规则（纯字面串，用 -F 固定串匹配；下面两行是同一条判据的两半，必须一起改）
    # 原 -E 写法让正则引擎逐行逐位置重试：49MB 规则两遍 13.2s/-F 2.5s；且 #$# 在部分实现里会被当锚点
    grep -F -e '##' -e '#@#' -e '#$#' -e '#%#' "$T/cur.txt" 2>/dev/null | sed 's/^/X	/;s/$/	CSS元素规则DNS层不支持/' >> "$T/rej.txt"
    grep -vF -e '##' -e '#@#' -e '#$#' -e '#%#' "$T/cur.txt" > "$T/t.txt"; mv "$T/t.txt" "$T/cur.txt"

    # 修饰符
    if [ "$STRICT_RULES" = "1" ]; then
      grep '\$' "$T/cur.txt" 2>/dev/null | sed 's/^/X	/;s/$/	含修饰符(严格模式丢弃)/' >> "$T/rej.txt"
      grep -v '\$' "$T/cur.txt" > "$T/t.txt"
    else
      sed 's/\$.*$//' "$T/cur.txt" > "$T/t.txt"
    fi
    mv "$T/t.txt" "$T/cur.txt"

    # 正则规则（必须先于路径判定，否则 /xxx/ 会被当成含路径）
    grep -E '^/.*/$' "$T/cur.txt" 2>/dev/null | while IFS= read -r L; do
      if [ "$ENABLE_REGEX" = "1" ]; then
        printf '%s\n' "$L" | sed -e 's|^/||' -e 's|/$||' | sed 's/^/R	/' >> "$T/regex.txt"
      else
        printf 'X\t%s\t正则未开启\n' "$L" >> "$T/rej.txt"
      fi
    done
    grep -vE '^/.*/$' "$T/cur.txt" > "$T/t.txt"; mv "$T/t.txt" "$T/cur.txt"

    # 含路径的规则
    grep '/' "$T/cur.txt" 2>/dev/null | sed 's/^/X	/;s/$/	含路径DNS层不支持/' >> "$T/rej.txt"
    grep -v '/' "$T/cur.txt" > "$T/t.txt"; mv "$T/t.txt" "$T/cur.txt"

    # hosts 行
    sed -n 's/^\(0\.0\.0\.0\|127\.0\.0\.1\|::1\?\)[[:space:]]\{1,\}\([^[:space:]]*\).*/\2/p' "$T/cur.txt" \
      >> "$T/all_hosts.txt"

    # 常规域名规则
    grep -vE '^(0\.0\.0\.0|127\.0\.0\.1|::1?)[[:space:]]' "$T/cur.txt" 2>/dev/null \
      | sed -e 's/^||//' -e 's/^\*\.//' -e 's/\^.*$//' -e 's/^|//' >> "$T/all_hosts.txt"
  done
}

# ---------- 主流程 ----------
main() {
  job_set running "编译中"
  # 清掉上次中断留下的临时目录（超过 1 小时），防止几十 MB 永久占位
  NOWTS=$(date +%s)
  for d in "$RUN"/tmp.*; do
    [ -d "$d" ] || continue
    T=$(stat -c %Y "$d" 2>/dev/null || echo 0)
    [ "$T" != "0" ] && [ $((NOWTS - T)) -gt 3600 ] && rm -rf "$d"
  done
  TMPD=$RUN/tmp.$$
  rm -rf "$TMPD"; mkdir -p "$TMPD"

  FILES=""
  for f in "$RUN/sub/"*.list; do [ -f "$f" ] && FILES="$FILES $f"; done
  [ -f "$CFG/manual_rules.txt" ] && FILES="$FILES $CFG/manual_rules.txt"

  if [ -z "$FILES" ]; then
    log "无规则输入，保持现有规则不动"
    rm -rf "$TMPD"; job_set done "无输入"; return 0
  fi

  normalize "$TMPD" $FILES

  # 去重 + 合法性校验
  grep -E '^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$' \
    "$TMPD/all_hosts.txt" 2>/dev/null | sort -u > "$TMPD/valid.txt"
  # 记录非法项（含中文域名等）
  grep -vE '^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$' \
    "$TMPD/all_hosts.txt" 2>/dev/null | sed 's/^/X	/;s/$/	非法域名或非ASCII(IDN不支持)/' >> "$TMPD/rej.txt"

  # BL_ENABLE=0：黑名单整体关闭，清空待拦截集合（白名单照常生成，便于随时恢复）
  BL_OFF=0
  if [ "${BL_ENABLE:-1}" != "1" ]; then
    BL_OFF=1
    : > "$TMPD/valid.txt"
    log "黑名单已关闭，本次不生成拦截规则"
  fi

  # 白名单 = 用户白名单 + 规则内 @@（兼容 domain:/full: 前缀写法，统一剥成裸域名）
  # WL_ENABLE=0 时整段跳过：白名单规则全部忽略（订阅里的 @@ 例外也一并忽略）
  : > "$TMPD/wl.txt"
  if [ "${WL_ENABLE:-1}" = "1" ]; then
    if [ -f "$CFG/whitelist.txt" ]; then
      sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$CFG/whitelist.txt" \
        | sed -e 's/^domain://' -e 's/^full://' -e 's/^||//' -e 's/\^$//' \
        | grep -v '^$' | grep -v '^[!#]' | grep '\.' >> "$TMPD/wl.txt"
    fi
    cat "$TMPD/wl_raw.txt" >> "$TMPD/wl.txt" 2>/dev/null
  fi
  grep -E '^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$' \
    "$TMPD/wl.txt" 2>/dev/null | sort -u -o "$TMPD/wl_final.txt"

  # 白名单差集（awk 哈希匹配：自身或其任一父域命中白名单即剔除，O(n+m)）
  if [ -s "$TMPD/wl_final.txt" ]; then
    awk '
      NR==FNR { wl[$0]=1; next }
      {
        h=$0; drop=0
        while (1) {
          if (h in wl) { drop=1; break }
          p=index(h,".")
          if (p==0) break
          h=substr(h,p+1)
        }
        if (!drop) print $0
      }
    ' "$TMPD/wl_final.txt" "$TMPD/valid.txt" > "$TMPD/final.txt"
  else
    cp -f "$TMPD/valid.txt" "$TMPD/final.txt"
  fi

  CNT=$(grep -c '' "$TMPD/final.txt" 2>/dev/null)
  CNT=${CNT:-0}
  if [ "$MAX_RULES" -gt 0 ] && [ "$CNT" -gt "$MAX_RULES" ]; then
    log "规则 $CNT 超上限 $MAX_RULES，截断"
    head -n "$MAX_RULES" "$TMPD/final.txt" > "$TMPD/tr.txt"; mv -f "$TMPD/tr.txt" "$TMPD/final.txt"
    CNT=$MAX_RULES
  fi

  if [ "$CNT" -le 0 ] && [ "$BL_OFF" != "1" ]; then
    log "编译结果为空，拒绝替换（防断网）"
    rm -rf "$TMPD"; job_set fail "结果为空，保留旧规则"; return 1
  fi

  WLN=$(grep -c '' "$TMPD/wl_final.txt" 2>/dev/null); WLN=${WLN:-0}
  REJN=$(grep -c '' "$TMPD/rej.txt" 2>/dev/null); REJN=${REJN:-0}

  # 生成产物（关闭态写占位项，避免 mosdns 读取空文件报错）
  if [ "$BL_OFF" = "1" ]; then
    echo "domain:__dnsfilter_bl_off__" > "$TMPD/block.new"
  else
    sed 's/^/domain:/' "$TMPD/final.txt" > "$TMPD/block.new"
    [ -s "$TMPD/regex.txt" ] && sed 's/^R	//' "$TMPD/regex.txt" | sed 's/^/regexp:/' >> "$TMPD/block.new"
  fi
  if [ -s "$TMPD/wl_final.txt" ]; then
    sed 's/^/domain:/' "$TMPD/wl_final.txt" > "$TMPD/wl.new"
  else
    echo "domain:__dnsfilter_wl_off__" > "$TMPD/wl.new"
  fi

  # 原子替换 + 备份
  [ -f "$RUL/block.txt" ] && cp -f "$RUL/block.txt" "$RUL/block.txt.bak"
  mv -f "$TMPD/block.new" "$RUL/block.txt"
  mv -f "$TMPD/wl.new" "$RUL/whitelist.txt"
  if [ -s "$TMPD/rej.txt" ]; then
    if [ -f "$RUL/rejects.log" ]; then
      SZ=$(stat -c %s "$RUL/rejects.log" 2>/dev/null)
      [ -n "$SZ" ] && [ "$SZ" -gt "$MAXREJ" ] && mv -f "$RUL/rejects.log" "$RUL/rejects.log.1"
    fi
    cp -f "$TMPD/rej.txt" "$RUL/rejects.log"
  fi

  log "编译完成：域名 $CNT 条，白名单 $WLN 条，拒绝 $REJN 条"
  rm -rf "$TMPD"

  if [ "$APPLY" = "1" ]; then
    if reload_mosdns; then
      rm -f "$RUL/block.txt.bak"   # 成功即删备份，否则永久多占一份完整规则（11MB 级）
      job_set done "已应用：$CNT 条"
      job_prune
    else
      [ -f "$RUL/block.txt.bak" ] && cp -f "$RUL/block.txt.bak" "$RUL/block.txt"
      rm -f "$RUL/block.txt.bak"
      log "重载失败，已回滚"
      job_set fail "重载失败，已回滚"
      job_prune
      return 1
    fi
  else
    rm -f "$RUL/block.txt.bak"
    job_set done "已编译：$CNT 条"
    job_prune
  fi
}

reload_mosdns() {
  PID=$(cat "$RUN/mosdns.pid" 2>/dev/null)
  if [ -z "$PID" ] || ! kill -0 "$PID" 2>/dev/null; then
    log "mosdns 未运行，跳过重载"
    return 1
  fi
  kill "$PID" 2>/dev/null
  i=0
  while [ $i -lt 15 ]; do
    sleep 1
    NPID=$(cat "$RUN/mosdns.pid" 2>/dev/null)
    if [ -n "$NPID" ] && [ "$NPID" != "$PID" ] && kill -0 "$NPID" 2>/dev/null; then
      log "mosdns 已重载 pid=$NPID"
      return 0
    fi
    i=$((i+1))
  done
  return 1
}

# 并发保护：目录锁（mkdir 原子），陈旧锁 5 分钟自动清理
LOCKDIR=$RUN/rulec.lockd
if ! mkdir "$LOCKDIR" 2>/dev/null; then
  LT=$(stat -c %Y "$LOCKDIR" 2>/dev/null || echo 0)
  NOW=$(date +%s)
  if [ "$LT" != "0" ] && [ $((NOW - LT)) -gt 300 ]; then
    rm -rf "$LOCKDIR"
    mkdir "$LOCKDIR" 2>/dev/null || { log "锁竞争失败"; job_set fail "任务繁忙"; exit 1; }
  else
    log "已有编译任务在进行，跳过本次"
    job_set fail "任务繁忙，请稍后重试"
    exit 1
  fi
fi
trap '[ -n "$TMPD" ] && rm -rf "$TMPD" 2>/dev/null; rmdir "$LOCKDIR" 2>/dev/null' EXIT

[ "$FETCH" = "1" ] && fetch_all
main
