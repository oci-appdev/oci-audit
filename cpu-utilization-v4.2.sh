#!/usr/bin/env bash
#
# cpu-utilization-v4.2.sh — a live, colourful Linux resource monitor.
# V4.2: guest network configuration and per-interface counters; V4.1.1 layout retained.
# d toggles inventory; --details prints full inventory and exits.
# Optional curl: IMDSv2 lookups once at startup; no OCI credentials needed.
#
#   * Bash + Linux /proc and /sys, coreutils (df, date), procps-ng (ps),
#     and optionally tput from ncurses. No python, no external monitors.
#   * Gradient block bars for CPU (aggregate + per core), memory, swap, disks.
#   * Live network throughput, load average, temperature, top processes.
#   * Rolling history charts from 1 minute to 6 hours, in constant memory.
#   * Flicker-free: each frame is assembled in memory and painted in one write.
#
# Usage:  ./cpu-utilization-v4.2.sh [-i SEC] [-w WINDOW] [-R ROWS] [-c FRAMES] [-anCrhV] [--details] [--identifiers]
# Keys: m live metrics, d inventory, j/k scroll, 1-5 history, q quit
#
set -uo pipefail

# ----------------------------------------------------------------- options ---
VERSION=4.2.1
NETWORK_INFO=0
NETWORK_ONLY=0
NETWORK_MODE=0
NETWORK_OFFSET=0
METRIC_MODE=0
METRIC_OFFSET=0
DETAIL_ONLY=0
SHOW_IDENTIFIERS=0
DETAIL_MODE=0
DETAIL_OFFSET=0
INTERVAL=1
MAXFRAMES=0        # 0 = run forever
WANT_COLOR=1
FORCE_COLOR=0
ASCII=0
INCLUDE_REMOTE=0   # NFS/CIFS are off by default: a stale mount blocks df
CHART_ROWS=3       # height of the CPU/memory history charts
WINDOW_ARG=15m

# History windows. Each keeps NBUCK averaged buckets, so a 6-hour view costs
# exactly as much memory as a 1-minute view; only the bucket span changes.
NBUCK=60
TIER_SECS=(60 300 900 3600 21600)
TIER_NAME=(1m 5m 15m 1h 6h)
NTIER=5
WINDOW=2

usage() {
  printf 'Version %s\n' "$VERSION"
  cat <<'EOF'
cpu-utilization-v4.2.sh — real-time Linux resource monitor

  -i, --interval SEC   refresh interval, decimals allowed (default: 1)
  -c, --count N        render N frames then exit (default: unlimited)
  -w, --window WIN     initial history window: 1m, 5m, 15m, 1h or 6h (default: 15m)
  -R, --chart-rows N   height of the history charts, 1-10 (default: 3)
  -a, --ascii          use ASCII bar characters instead of Unicode blocks
  -n, --no-color       disable colour output
  -C, --color          keep colour even when stdout is not a terminal
  -r, --remote         also report NFS/CIFS mounts (a stale mount can block df)
  -d, --details        print VM inventory once and exit
  --identifiers        include OCIDs and detailed guest network identifiers (sensitive)
  --network-info       include IP/CIDR, MAC, routes, DNS and listeners (sensitive)
  --network-details    sample local counters twice, print network report and exit
  -V, --version        print version and exit
  -h, --help           show this help

Keys while running:
  1 2 3 4 5            switch the history window
  , .                  cycle the history window
  d                    toggle VM inventory
  m                    toggle live detailed metrics (disk I/O, bytes, usage)
  n                    toggle network inventory and per-interface counters
  r                    refresh network configuration in network view
  j / k                scroll inventory or live metrics down/up
  q                    quit

OCI names are read from IMDSv2 at startup when curl is available.
If metadata is unavailable, the local OS hostname and IMDS status are shown.
Redirected frames include a UTC timestamp. CPU counts are OS-visible vCPUs.
Disk U/F/T = used/available/total; binary units in dashboard, exact bytes in metrics.
Filesystem percentages follow df (used / (used + available), rounded up).
Root filesystem usage is always shown near the top; m shows every collected mount.

History is collected only while the script runs, so a 6h chart needs 6h
of uptime to fill. Buckets already gathered are kept when you switch windows.
EOF
}

need_value() {   # $1 = flag as written, $2 = number of args still on the line
  (( $2 >= 2 )) && return 0
  printf 'sysmon: %s requires a value\n' "$1" >&2
  exit 2
}

while (($#)); do
  case "$1" in
    -i|--interval)  need_value "$1" $#; INTERVAL="$2";  shift 2 ;;
    -c|--count)     need_value "$1" $#; MAXFRAMES="$2"; shift 2 ;;
    -w|--window)    need_value "$1" $#; WINDOW_ARG="$2";  shift 2 ;;
    -R|--chart-rows) need_value "$1" $#; CHART_ROWS="$2";  shift 2 ;;
    -a|--ascii)     ASCII=1; shift ;;
    -n|--no-color)  WANT_COLOR=0; shift ;;
    -C|--color)     FORCE_COLOR=1; shift ;;
    -r|--remote)    INCLUDE_REMOTE=1; shift ;;
    -d|--details)   DETAIL_ONLY=1; shift ;;
    --identifiers) SHOW_IDENTIFIERS=1; NETWORK_INFO=1; shift ;;
    --network-info) NETWORK_INFO=1; shift ;;
    --network-details) NETWORK_INFO=1; NETWORK_ONLY=1; shift ;;
    -V|--version)   printf 'cpu-utilization %s\n' "$VERSION"; exit 0 ;;
    -h|--help)      usage; exit 0 ;;
    *) printf 'sysmon: unknown option %q\n\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ "$INTERVAL"  =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "sysmon: bad interval" >&2; exit 2; }
[[ "$MAXFRAMES" =~ ^[0-9]+$ ]]            || { echo "sysmon: bad count" >&2; exit 2; }
# A zero interval would spin the loop at 100% of a core: reject it. Stripping
# dots and zeros leaves nothing behind only when every digit is a zero.
[[ -n "${INTERVAL//[.0]/}" ]] || { echo "sysmon: interval must be greater than zero" >&2; exit 2; }
[[ "$CHART_ROWS" =~ ^[0-9]+$ ]] && (( CHART_ROWS >= 1 && CHART_ROWS <= 10 )) \
  || { echo "sysmon: chart rows must be 1-10" >&2; exit 2; }

resolve_window() {
  local t
  for (( t = 0; t < NTIER; t++ )); do
    [[ "$WINDOW_ARG" == "${TIER_NAME[t]}" ]] && { WINDOW=$t; return 0; }
  done
  printf 'sysmon: unknown window %q (choose %s)\n' "$WINDOW_ARG" "${TIER_NAME[*]}" >&2
  exit 2
}
resolve_window

# ------------------------------------------------------------------ styling ---
ESC=$'\e'
INTERACTIVE=0
[[ -t 1 ]] && (( ! DETAIL_ONLY && ! NETWORK_ONLY )) && INTERACTIVE=1

NCOLORS=8
command -v tput >/dev/null 2>&1 && NCOLORS=$(tput colors 2>/dev/null || echo 8)
[[ "$NCOLORS" =~ ^[0-9]+$ ]] || NCOLORS=8

# Piped or redirected output gets plain text unless colour is forced (--color,
# for the benefit of `less -R`).
(( INTERACTIVE || FORCE_COLOR )) || WANT_COLOR=0

if (( WANT_COLOR && NCOLORS >= 256 )); then
  RESET="${ESC}[0m"; BOLD="${ESC}[1m"; DIM="${ESC}[2m"
  TITLE="${ESC}[1;38;5;39m"; LABEL="${ESC}[38;5;110m"
  VALUE="${ESC}[1;38;5;253m"; MUTED="${ESC}[38;5;240m"
  ACCENT="${ESC}[38;5;208m"
  PALETTE=(46 82 118 154 190 226 220 214 208 202 196)
elif (( WANT_COLOR && NCOLORS >= 8 )); then
  RESET="${ESC}[0m"; BOLD="${ESC}[1m"; DIM="${ESC}[2m"
  TITLE="${ESC}[1;36m"; LABEL="${ESC}[36m"
  VALUE="${ESC}[1;37m"; MUTED="${ESC}[90m"
  ACCENT="${ESC}[33m"
  PALETTE=(32 32 32 32 33 33 33 31 31 31 31)   # green / yellow / red
else
  RESET=""; BOLD=""; DIM=""; TITLE=""; LABEL=""; VALUE=""; MUTED=""; ACCENT=""
  PALETTE=()
fi

PAL_CODE=()
PAL_N=${#PALETTE[@]}
for (( pi = 0; pi < PAL_N; pi++ )); do
  if (( NCOLORS >= 256 )); then PAL_CODE[pi]="${ESC}[38;5;${PALETTE[pi]}m"
  else PAL_CODE[pi]="${ESC}[${PALETTE[pi]}m"; fi
done

# Erase-to-end-of-line only makes sense when repainting a live terminal.
if (( INTERACTIVE )); then CLR="${ESC}[K"; else CLR=""; fi

# Do not split UTF-8 bytes on a non-UTF-8 terminal.
case "$(locale charmap 2>/dev/null || true)" in UTF-8|UTF8|utf-8|utf8) ;; *) ASCII=1 ;; esac
if (( ASCII )); then
  FULL='#'; EMPTY='.'; RULE='-'; DOT='*'; MID='|'; GAP='.'
else
  FULL='█'; EMPTY='░'; RULE='─'; DOT='⬤'; MID='·'; GAP='·'
fi

# Chart glyphs. A braille cell carries a 2-wide by 4-tall dot grid, so one
# text row is worth four plot rows and the line can actually slope. BITS is
# indexed (column * SUBH) + row; the odd numbering is the braille standard.
declare -a BITS CHART_CHARS
if (( ASCII )); then
  SUBW=1; SUBH=1; BITS=(1); CHART_CHARS=(' ' '#')
else
  SUBW=2; SUBH=4; BITS=(1 2 4 64 8 16 32 128)
  # U+2800+n encoded by hand: \u depends on the locale charmap, \x does not.
  for (( bn = 0; bn < 256; bn++ )); do
    printf -v bfmt '\\x%02x\\x%02x\\x%02x' 226 $(( 0xA0 | bn >> 6 )) $(( 0x80 | bn & 63 ))
    printf -v "CHART_CHARS[$bn]" "$bfmt"
  done
fi

# Fixed hues for the two network series so they stay distinguishable where the
# value gradient would render them identically.
if (( WANT_COLOR && NCOLORS >= 256 )); then
  RX_COLOR="${ESC}[38;5;45m"; TX_COLOR="${ESC}[38;5;208m"
elif (( WANT_COLOR && NCOLORS >= 8 )); then
  RX_COLOR="${ESC}[36m"; TX_COLOR="${ESC}[33m"
else
  RX_COLOR=""; TX_COLOR=""
fi

# Draw a gradient bar. $1 = percent 0..100, $2 = width. Emits a colour code
# only when it actually changes, so a 60-cell bar costs a handful of escapes.
bar() {
  local pct=$1 w=$2 i filled out="" last=-1 idx
  (( pct < 0 )) && pct=0
  (( pct > 100 )) && pct=100
  filled=$(( pct * w / 100 ))
  for (( i = 0; i < filled; i++ )); do
    (( idx = PAL_N ? i * PAL_N / w : 0 ))
    if (( idx != last )); then out+="${PAL_CODE[idx]:-}"; last=$idx; fi
    out+="$FULL"
  done
  if (( filled < w )); then
    out+="${MUTED}"
    for (( i = filled; i < w; i++ )); do out+="$EMPTY"; done
  fi
  printf '%s%s' "$out" "$RESET"
}

human() {       # bytes -> 12.3M
  local b=$1 u=0 frac=0
  local -a suf=(B K M G T P)
  while (( b >= 1024 && u < 5 )); do
    frac=$(( (b % 1024) * 10 / 1024 )); b=$(( b / 1024 )); (( u++ ))
  done
  if (( u == 0 )); then printf '%d%s' "$b" "${suf[u]}"
  else printf '%d.%d%s' "$b" "$frac" "${suf[u]}"; fi
}

pct_of() {      # used total -> integer percent, 0 when total is 0
  local used=$1 total=$2
  (( total > 0 )) || { printf 0; return; }
  printf '%d' $(( used * 100 / total ))
}

now_ms() {     # wall clock in milliseconds
  if [[ -n "${EPOCHREALTIME:-}" ]]; then
    local t="${EPOCHREALTIME/,/.}" sec frac
    sec="${t%.*}"; frac="${t#*.}"; frac="${frac:0:3}"
    printf '%d' $(( 10#$sec * 1000 + 10#${frac:-0} ))
  else
    date +%s%3N
  fi
}

short_path() { # keep the meaningful tail of a long mount point
  local m="$1" ell='…'
  (( ASCII )) && ell='~'
  if (( ${#m} > 9 )); then printf '%s%s' "$ell" "${m: -8}"; else printf '%s' "$m"; fi
}

# --------------------------------------------------------------- collectors ---
declare -a PREV_TOTAL=() PREV_IDLE=() CUR_TOTAL=() CUR_IDLE=() CPU_PCT=()
NCPU=0
PREV_IOWAIT=0 PREV_STEAL=0 CPU_IOWAIT=0 CPU_STEAL=0

cpu_ratio() {
  local delta=$1 total=$2
  if (( total <= 0 || delta <= 0 )); then printf 0
  elif (( delta >= total )); then printf 100
  else printf '%d' "$(( delta * 100 / total ))"; fi
}

sample_cpu() {
  local i=0 label user nice system idle iowait irq softirq steal rest
  local cur_iowait=0 cur_steal=0 dt di
  CUR_TOTAL=(); CUR_IDLE=()
  while read -r label user nice system idle iowait irq softirq steal rest; do
    case "$label" in cpu|cpu[0-9]*) ;; *) continue ;; esac
    iowait=${iowait:-0}; irq=${irq:-0}; softirq=${softirq:-0}; steal=${steal:-0}
    CUR_IDLE[i]=$(( idle + iowait ))
    CUR_TOTAL[i]=$(( user + nice + system + idle + iowait + irq + softirq + steal ))
    if [[ "$label" == cpu ]]; then cur_iowait=$iowait; cur_steal=$steal; fi
    (( i++ ))
  done < /proc/stat
  NCPU=$i

  CPU_PCT=()
  for (( i = 0; i < NCPU; i++ )); do
    local pt=${PREV_TOTAL[i]:-0} pi=${PREV_IDLE[i]:-0}
    dt=$(( CUR_TOTAL[i] - pt )); di=$(( CUR_IDLE[i] - pi ))
    if (( dt <= 0 || di < 0 )); then CPU_PCT[i]=0
    elif (( di >= dt )); then CPU_PCT[i]=0
    else CPU_PCT[i]=$(( (dt - di) * 100 / dt )); fi
  done
  dt=$(( ${CUR_TOTAL[0]:-0} - ${PREV_TOTAL[0]:-0} ))
  CPU_IOWAIT=$(cpu_ratio "$(( cur_iowait - PREV_IOWAIT ))" "$dt")
  CPU_STEAL=$(cpu_ratio "$(( cur_steal - PREV_STEAL ))" "$dt")
  PREV_IOWAIT=$cur_iowait; PREV_STEAL=$cur_steal
  PREV_TOTAL=("${CUR_TOTAL[@]}"); PREV_IDLE=("${CUR_IDLE[@]}")
}

MEM_TOTAL=0 MEM_USED=0 MEM_CACHE=0 SWAP_TOTAL=0 SWAP_USED=0
sample_mem() {
  local key val unit avail=0 free=0 buffers=0 cached=0 sreclaim=0 swfree=0
  MEM_TOTAL=0; SWAP_TOTAL=0
  while read -r key val unit; do
    case "$key" in
      MemTotal:)     MEM_TOTAL=$(( val * 1024 )) ;;
      MemFree:)      free=$(( val * 1024 )) ;;
      MemAvailable:) avail=$(( val * 1024 )) ;;
      Buffers:)      buffers=$(( val * 1024 )) ;;
      Cached:)       cached=$(( val * 1024 )) ;;
      SReclaimable:) sreclaim=$(( val * 1024 )) ;;
      SwapTotal:)    SWAP_TOTAL=$(( val * 1024 )) ;;
      SwapFree:)     swfree=$(( val * 1024 )) ;;
    esac
  done < /proc/meminfo
  if (( avail > 0 )); then MEM_USED=$(( MEM_TOTAL - avail ))
  else MEM_USED=$(( MEM_TOTAL - free - buffers - cached - sreclaim )); fi
  (( MEM_USED < 0 )) && MEM_USED=0
  MEM_CACHE=$(( buffers + cached + sreclaim ))
  SWAP_USED=$(( SWAP_TOTAL - swfree ))
  (( SWAP_USED < 0 )) && SWAP_USED=0
}

PREV_RX=-1 PREV_TX=-1 PREV_MS=0 RX_RATE=0 TX_RATE=0 RX_TOTAL=0 TX_TOTAL=0 NET_IFACES=0
declare -a NET_COUNTER_ROWS=() NETWORK_CONFIG=() NETWORK_LINES=()
declare -A NET_PREV=() NET_NEXT=()
NET_PRIMARY=''
NET_VALID=0
sample_net() {
  local now
  now=$(io_clock_ms) || return
  sample_net_from "$now" < /proc/net/dev
}

# Pure stdin parser with caller-supplied monotonic milliseconds for fixtures.
sample_net_from() {
  local now=$1 row iface counters elapsed=0 selected key previous rb rp re rd tb tp te td
  local dr dt rr tr rx=0 tx=0 value ok
  local -a vals
  NET_IFACES=0 NET_VALID=0 RX_RATE=0 TX_RATE=0
  NET_COUNTER_ROWS=()
  NET_NEXT=()
  if (( PREV_MS > 0 && now > PREV_MS )); then elapsed=$((now-PREV_MS)); fi
  while IFS= read -r row; do
    [[ "$row" == *:* ]] || continue
    iface=${row%%:*}; iface=${iface//[[:space:]]/}
    [[ "$iface" =~ ^[A-Za-z0-9_.@-]+$ ]] || continue
    counters=${row#*:}
    read -r -a vals <<< "$counters"
    (( ${#vals[@]} == 16 )) || continue
    ok=1
    for value in "${vals[@]}"; do
      [[ "$value" =~ ^(0|[1-9][0-9]*)$ ]] || { ok=0; break; }
    done
    (( ok )) || continue
    rb=${vals[0]}; rp=${vals[1]}; re=${vals[2]}; rd=${vals[3]}
    tb=${vals[8]}; tp=${vals[9]}; te=${vals[10]}; td=${vals[11]}
    selected=1
    case "$iface" in lo|veth*|docker*|br-*|virbr*|tap*|tun*) selected=0 ;; esac
    rr='n/a'; tr='n/a'
    NET_NEXT["$iface"]="$rb $tb"
    previous=${NET_PREV[$iface]-}
    if [[ -n "$previous" ]] && (( elapsed > 0 )); then
      read -r dr dt <<< "$previous"
      if (( rb >= dr && tb >= dt )); then
        rr=$(( (rb-dr)*1000/elapsed )); tr=$(( (tb-dt)*1000/elapsed ))
        if (( selected )); then
          RX_RATE=$((RX_RATE+rr)); TX_RATE=$((TX_RATE+tr)); ((NET_VALID++))
        fi
      fi
    fi
    if (( selected )); then
      rx=$((rx+rb)); tx=$((tx+tb)); ((NET_IFACES++))
    fi
    # Format only when requested by the network view/report; keep exact
    # integers in the underlying counters and evidence lines.
    NET_COUNTER_ROWS+=("$iface | RX $rr B/s | TX $tr B/s"
      "  RX bytes $rb | packets $rp | errors $re | dropped $rd"
      "  TX bytes $tb | packets $tp | errors $te | dropped $td")
  done
  NET_PREV=()
  for key in "${!NET_NEXT[@]}"; do NET_PREV["$key"]=${NET_NEXT[$key]}; done
  RX_TOTAL=$rx; TX_TOTAL=$tx; PREV_MS=$now
}

# ---- V4.1 live I/O: Linux block-layer counters, not OCI API metrics --------
# Linux diskstats sectors are 512 bytes regardless of the device sector size.
# Count leaf whole disks only; do not double count partitions, LVM/MD stacks,
# loop devices, or compressed RAM disks. Leaf virtual cloud disks are included.
declare -A D_PREV=() D_NEXT=() D_ROWS=()
declare -a D_KEYS=() FS_ROWS=()
ROOT_FS_ROW=''
D_MS=0 D_VALID=0 D_COUNT=0 D_READ_B=0 D_WRITE_B=0 D_READ_OP=0 D_WRITE_OP=0
D_R_BPS=0 D_W_BPS=0 D_R_IOPS=0 D_W_IOPS=0 D_INFLIGHT=0
D_QUEUE100=0 D_R_AWAIT100=0 D_W_AWAIT100=0 D_MAX_BUSY100=0
D_R_INTERVAL=0 D_W_INTERVAL=0

# Monotonic elapsed time in milliseconds, from the kernel's uptime clock.
io_clock_ms() {
  local up sec frac
  read -r up _ < /proc/uptime || return 1
  sec=${up%.*}; frac=${up#*.}; frac="${frac}000"
  [[ "$sec" =~ ^[0-9]+$ && "$frac" =~ ^[0-9]+$ ]] || return 1
  printf '%s' "$(( 10#$sec * 1000 + 10#${frac:0:3} ))"
}

# Pure arithmetic shared by the collector and fixture tests. Ratios are
# hundredths, displayed without requiring floating-point external commands.
io_decimal() { local n=$1; printf '%d.%02d' "$((n/100))" "$((n%100))"; }

sample_disk_io() {
  local now elapsed=0 major minor dev r rm rs rt w wm ws wt infl busy weighted rest key path slave
  local pr prs prt pw pws pwt pb pq dr ds dt dw dws dwt db dq busy100 rq wq qfmt bfmt
  local sum_dr=0 sum_dw=0 sum_ds=0 sum_dws=0 sum_dt=0 sum_dwt=0 sum_dq=0 valid=0
  now=$(io_clock_ms) || return
  (( D_MS > 0 && now > D_MS )) && elapsed=$((now-D_MS))
  D_NEXT=(); D_ROWS=(); D_KEYS=(); D_COUNT=0; D_VALID=0
  D_READ_B=0 D_WRITE_B=0 D_READ_OP=0 D_WRITE_OP=0 D_INFLIGHT=0
  D_MAX_BUSY100=0 D_QUEUE100=0 D_R_AWAIT100=0 D_W_AWAIT100=0
  D_R_BPS=0 D_W_BPS=0 D_R_IOPS=0 D_W_IOPS=0 D_R_INTERVAL=0 D_W_INTERVAL=0
  [[ -r /proc/diskstats ]] || { D_PREV=(); D_MS=0; return; }
  while read -r major minor dev r rm rs rt w wm ws wt infl busy weighted rest; do
    [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ && "$dev" =~ ^[A-Za-z0-9_.-]+$ ]] || continue
    case "$dev" in loop*|ram*|zram*|fd*) continue ;; esac
    path="/sys/dev/block/$major:$minor"
    [[ -e "$path" && ! -e "$path/partition" ]] || continue
    # Any lower-level slave means this is a stacked device.
    slave=''
    for slave in "$path"/slaves/*; do [[ -e "$slave" ]] && break; done
    [[ -n "$slave" && -e "$slave" ]] && continue
    [[ "$r $rs $rt $w $ws $wt $infl $busy $weighted" =~ ^[0-9]+(\ [0-9]+){8}$ ]] || continue
    key="$major:$minor:$dev"
    D_NEXT[$key]="$r $rs $rt $w $ws $wt $busy $weighted"
    D_KEYS+=("$key"); ((D_COUNT++))
    D_READ_B=$((D_READ_B+rs*512)); D_WRITE_B=$((D_WRITE_B+ws*512))
    D_READ_OP=$((D_READ_OP+r)); D_WRITE_OP=$((D_WRITE_OP+w)); D_INFLIGHT=$((D_INFLIGHT+infl))
    D_ROWS[$key]="$dev: counters warming up | queue now $infl"
    if ((elapsed<=0)) || [[ -z "${D_PREV[$key]:-}" ]]; then continue; fi
    read -r pr prs prt pw pws pwt pb pq <<< "${D_PREV[$key]}"
    dr=$((r-pr)); ds=$((rs-prs)); dt=$((rt-prt))
    dw=$((w-pw)); dws=$((ws-pws)); dwt=$((wt-pwt)); db=$((busy-pb)); dq=$((weighted-pq))
    ((dr<0 || ds<0 || dt<0 || dw<0 || dws<0 || dwt<0 || db<0 || dq<0)) && continue
    ((valid++))
    sum_dr=$((sum_dr+dr)); sum_dw=$((sum_dw+dw)); sum_ds=$((sum_ds+ds)); sum_dws=$((sum_dws+dws))
    sum_dt=$((sum_dt+dt)); sum_dwt=$((sum_dwt+dwt)); sum_dq=$((sum_dq+dq))
    busy100=$((db*10000/elapsed)); ((busy100>10000)) && busy100=10000
    ((busy100>D_MAX_BUSY100)) && D_MAX_BUSY100=$busy100
    rq='n/a'; wq='n/a'
    ((dr>0)) && printf -v rq '%d.%02d' "$((dt/dr))" "$((dt*100/dr%100))"
    ((dw>0)) && printf -v wq '%d.%02d' "$((dwt/dw))" "$((dwt*100/dw%100))"
    printf -v bfmt '%d.%02d' "$((busy100/100))" "$((busy100%100))"
    printf -v qfmt '%d.%02d' "$((dq/elapsed))" "$((dq*100/elapsed%100))"
    D_ROWS[$key]="$dev | R $((dr*1000/elapsed)) ops/s | W $((dw*1000/elapsed)) ops/s"$'\n'"  R $((ds*512000/elapsed)) B/s | W $((dws*512000/elapsed)) B/s"$'\n'"  R $((rs*512)) B total | W $((ws*512)) B total"$'\n'"  await R $rq ms W $wq ms | busy $bfmt%"$'\n'"  queue avg $qfmt | in-flight $infl"
  done < /proc/diskstats
  D_PREV=()
  for key in "${D_KEYS[@]}"; do D_PREV[$key]=${D_NEXT[$key]}; done
  D_MS=$now; D_VALID=$valid
  ((elapsed>0 && valid>0)) || return 0
  D_R_INTERVAL=$sum_dr; D_W_INTERVAL=$sum_dw
  D_R_IOPS=$((sum_dr*1000/elapsed)); D_W_IOPS=$((sum_dw*1000/elapsed))
  D_R_BPS=$((sum_ds*512000/elapsed)); D_W_BPS=$((sum_dws*512000/elapsed))
  D_QUEUE100=$((sum_dq*100/elapsed))
  ((sum_dr>0)) && D_R_AWAIT100=$((sum_dt*100/sum_dr))
  ((sum_dw>0)) && D_W_AWAIT100=$((sum_dwt*100/sum_dw))
  return 0
}

sample_filesystems() {
  local size used avail cap mnt
  local -A seen=()
  FS_ROWS=(); ROOT_FS_ROW=''
  # Explicit root path is always requested first. GNU df's selected columns
  # avoid splitting device names with spaces; the final target may contain spaces.
  while read -r size used avail cap mnt; do
    [[ "$size" =~ ^[0-9]+$ && "$used" =~ ^[0-9]+$ && "$avail" =~ ^[0-9]+$ && "$cap" =~ ^[0-9]+%$ && -n "$mnt" ]] || continue
    [[ -n "${seen[$mnt]:-}" ]] && continue
    seen[$mnt]=1
    if [[ "$mnt" == / ]]; then ROOT_FS_ROW="$size $used $avail $cap $mnt"
    else FS_ROWS+=("$size $used $avail $cap $mnt"); fi
  done < <(LC_ALL=C df -B1 --output=size,used,avail,pcent,target -- "${REAL_MOUNTS[@]}" 2>/dev/null)
  [[ -n "$ROOT_FS_ROW" ]] && FS_ROWS=("$ROOT_FS_ROW" "${FS_ROWS[@]}")
  return 0
}

# One compact line per filesystem. Values use binary units (GiB etc.).
# Keep root usage near the top even when optional panels cannot fit.
storage_line() {
  local row=$1 size used avail cap mnt u f t label
  read -r size used avail cap mnt <<< "$row"
  u=$(human "$used"); f=$(human "$avail"); t=$(human "$size")
  label="$mnt"
  if (( INTERACTIVE && COLS < 85 )); then
    label=$(short_path "$mnt")
    line "${LABEL}Disk $label${RESET} $cap U:$u F:$f T:$t"
  else
    line "${LABEL}Disk $label${RESET} $cap used | Used: $u | Free: $f | Total: $t"
  fi
}

storage_rows() {
  local limit=$1 row size used avail cap mnt shown=0
  for row in "${FS_ROWS[@]}"; do
    read -r size used avail cap mnt <<< "$row"
    [[ "$mnt" == / ]] && continue
    (( shown >= limit )) && break
    storage_line "$row"
    (( shown++ ))
  done
  return 0
}

# Detailed metric lines are built only when requested or redirected.
metric_rows() {
  local load1 load5 load15 procs row key fs size used avail cap mnt rq='n/a' wq='n/a'
  read -r load1 load5 load15 procs _ < /proc/loadavg
  METRIC_LINES=(
    "CPU: ${CPU_PCT[0]:-0}% | iowait $CPU_IOWAIT% | steal $CPU_STEAL%"
    "Load avg (1m/5m/15m): $load1 / $load5 / $load15"
    "Tasks running/total: $procs"
    "Memory: $(pct_of "$MEM_USED" "$MEM_TOTAL")% | used $MEM_USED B"
    "Memory available: $((MEM_TOTAL-MEM_USED)) B | total $MEM_TOTAL B"
    "Memory cache: $MEM_CACHE B"
    "Swap: used $SWAP_USED B | total $SWAP_TOTAL B"
    "FILESYSTEM USAGE (bytes)"
    "Free = available to unprivileged users (df)."
    "Used% = used/(used+available), rounded up."
    "Reserved space may make used+available < total."
  )
  for row in "${FS_ROWS[@]}"; do
    read -r size used avail cap mnt <<< "$row"
    METRIC_LINES+=("$mnt | used $cap" "  used $used B | free $avail B" "  total $size B")
  done
  (( ${#FS_ROWS[@]} > 0 )) || METRIC_LINES+=("No supported filesystem data")
  METRIC_LINES+=(
    "NETWORK (selected guest interfaces)"
    "Receive: $RX_RATE B/s"
    "Receive total: $RX_TOTAL B"
    "Transmit: $TX_RATE B/s"
    "Transmit total: $TX_TOTAL B"
    "DISK I/O (leaf whole devices)"
    "Devices with interval data: $D_VALID/$D_COUNT"
  )
  if ((D_VALID>0)); then
    ((D_R_INTERVAL>0)) && rq=$(io_decimal "$D_R_AWAIT100")
    ((D_W_INTERVAL>0)) && wq=$(io_decimal "$D_W_AWAIT100")
    METRIC_LINES+=("Read: $D_R_IOPS ops/s | $D_R_BPS B/s" "Write: $D_W_IOPS ops/s | $D_W_BPS B/s" "Read await: $rq ms | Write await: $wq ms" "Queue avg: $(io_decimal "$D_QUEUE100") | in-flight: $D_INFLIGHT" "Busiest disk: $(io_decimal "$D_MAX_BUSY100")%")
  else METRIC_LINES+=("Interval I/O: unavailable / warming up"); fi
  if ((D_COUNT>0)); then
    METRIC_LINES+=("Read total: $D_READ_B B | $D_READ_OP ops" "Write total: $D_WRITE_B B | $D_WRITE_OP ops")
  fi
  for key in "${D_KEYS[@]}"; do
    while IFS= read -r row; do METRIC_LINES+=("$row"); done <<< "${D_ROWS[$key]}"
  done
  return 0
}

render_metrics() {
  metric_rows
  local room=$((ROWS-3)) total=${#METRIC_LINES[@]} i
  ((room<1)) && room=1
  ((METRIC_OFFSET>total-room)) && METRIC_OFFSET=$((total-room))
  ((METRIC_OFFSET<0)) && METRIC_OFFSET=0
  FRAME=''
  line "${TITLE}LIVE METRICS | ${OCI_DISPLAY_NAME:-$OS_HOSTNAME}${RESET}"
  for ((i=METRIC_OFFSET;i<total && i<METRIC_OFFSET+room;i++)); do line "${METRIC_LINES[i]}"; done
  line "${MUTED}m monitor | j/k scroll | q quit | $((METRIC_OFFSET+1))/$total${RESET}"
}

read_temp() {   # highest reported thermal zone, in whole degrees C; empty if none
  local f v best=""
  for f in /sys/class/thermal/thermal_zone*/temp; do
    [[ -r "$f" ]] || continue
    read -r v < "$f" 2>/dev/null || continue
    [[ "$v" =~ ^[0-9]+$ ]] || continue
    (( v > 1000 )) && v=$(( v / 1000 ))
    if [[ -z "$best" ]] || (( v > best )); then best=$v; fi
  done
  printf '%s' "$best"
}

fmt_uptime() {
  local secs=${1%%.*} d h m
  d=$(( secs / 86400 )); h=$(( secs % 86400 / 3600 )); m=$(( secs % 3600 / 60 ))
  if   (( d > 0 )); then printf '%dd %dh %dm' "$d" "$h" "$m"
  elif (( h > 0 )); then printf '%dh %dm' "$h" "$m"
  else printf '%dm' "$m"; fi
}


# --------------------------------------------------------------- history ---
# Four metrics x five windows x NBUCK buckets, flattened into one integer
# array indexed ((metric * NTIER) + tier) * NBUCK + slot. Every window keeps a
# fixed 60 buckets, so a 6-hour view costs exactly what a 1-minute view costs;
# only the seconds-per-bucket differs. Nothing grows without bound.
M_CPU=0; M_MEM=1; M_RX=2; M_TX=3; NMET=4
declare -a HIST=() ACC=() ACC_N=() TIER_SLOT=() TIER_FILL=() TIER_EDGE=()

hist_init() {
  local m t i
  for (( m = 0; m < NMET; m++ )); do
    for (( t = 0; t < NTIER; t++ )); do
      ACC[m*NTIER+t]=0
      for (( i = 0; i < NBUCK; i++ )); do HIST[(m*NTIER+t)*NBUCK+i]=0; done
    done
  done
  for (( t = 0; t < NTIER; t++ )); do
    ACC_N[t]=0; TIER_SLOT[t]=0; TIER_FILL[t]=0; TIER_EDGE[t]=0
  done
}

# Seal the in-progress bucket of one tier. $2..$5 are the readings from the
# sample now arriving; they are used only to backfill buckets that elapsed
# without any sample landing in them, which is the best estimate available.
hist_close() {
  local t=$1 slot=${TIER_SLOT[$1]} n=${ACC_N[$1]} m
  local -a cur=("$2" "$3" "$4" "$5")
  for (( m = 0; m < NMET; m++ )); do
    if (( n > 0 )); then
      HIST[(m*NTIER+t)*NBUCK+slot]=$(( ACC[m*NTIER+t] / n ))
    else
      HIST[(m*NTIER+t)*NBUCK+slot]=${cur[m]}
    fi
    ACC[m*NTIER+t]=0
  done
  ACC_N[t]=0
  TIER_SLOT[t]=$(( (slot + 1) % NBUCK ))
  (( TIER_FILL[t] < NBUCK )) && TIER_FILL[t]=$(( TIER_FILL[t] + 1 ))
}

hist_push() {   # cpu% mem% rx-bytes/s tx-bytes/s
  local cpu=$1 mem=$2 rx=$3 tx=$4 now t span guard
  now=$(now_ms)
  for (( t = 0; t < NTIER; t++ )); do
    span=$(( TIER_SECS[t] * 1000 / NBUCK ))
    (( span < 1 )) && span=1
    (( TIER_EDGE[t] == 0 )) && TIER_EDGE[t]=$(( now + span ))
    # Seal elapsed buckets BEFORE this sample is accumulated: a reading taken
    # at or after the edge belongs to the new bucket, not the one it closes.
    guard=0
    while (( now >= TIER_EDGE[t] && guard < NBUCK )); do
      hist_close "$t" "$cpu" "$mem" "$rx" "$tx"
      TIER_EDGE[t]=$(( TIER_EDGE[t] + span ))
      (( guard++ ))
    done
    # After a suspend or SIGSTOP the edge can be hours behind. Once a whole
    # ring has been rotated there is nothing left to backfill, so resynchronise
    # instead of spinning through the missed spans.
    (( guard >= NBUCK )) && TIER_EDGE[t]=$(( now + span ))
    ACC[M_CPU*NTIER+t]=$(( ACC[M_CPU*NTIER+t] + cpu ))
    ACC[M_MEM*NTIER+t]=$(( ACC[M_MEM*NTIER+t] + mem ))
    ACC[M_RX*NTIER+t]=$((  ACC[M_RX*NTIER+t]  + rx  ))
    ACC[M_TX*NTIER+t]=$((  ACC[M_TX*NTIER+t]  + tx  ))
    ACC_N[t]=$(( ACC_N[t] + 1 ))
  done
}

HSER=()
hist_series() {  # $1 metric, $2 tier -> HSER oldest first, partial bucket last
  local m=$1 t=$2 fill=${TIER_FILL[$2]} base=$(( ($1 * NTIER + $2) * NBUCK )) i slot
  HSER=()
  for (( i = 0; i < fill; i++ )); do
    slot=$(( (TIER_SLOT[t] - fill + i + NBUCK) % NBUCK ))
    HSER+=( "${HIST[base+slot]}" )
  done
  (( ACC_N[t] > 0 )) && HSER+=( $(( ACC[m*NTIER+t] / ACC_N[t] )) )
}

fmt_dur() {
  local sec=$1 h m
  h=$(( sec / 3600 )); m=$(( sec % 3600 / 60 )); sec=$(( sec % 60 ))
  if   (( h > 0 )); then printf '%dh%02dm' "$h" "$m"
  elif (( m > 0 )); then if (( sec > 0 )); then printf '%dm%02ds' "$m" "$sec"; else printf '%dm' "$m"; fi
  else printf '%ds' "$sec"; fi
}

# ------------------------------------------------------------------ display ---
declare -a REAL_MOUNTS=()
scan_mounts() {   # only physically-backed filesystems; skips tmpfs, cgroup, fuse, ...
  local -A seen=()
  local dev mp fstype rest
  REAL_MOUNTS=(/)
  seen[/]=1
  while read -r dev mp fstype rest; do
    case "$fstype" in
      ext2|ext3|ext4|xfs|btrfs|zfs|f2fs|jfs|reiserfs|bcachefs|\
      vfat|exfat|ntfs|ntfs3|hfsplus|apfs|ufs) ;;
      nfs|nfs4|cifs|smbfs|sshfs)
        # A hung server makes df block forever, which would freeze the display.
        (( INCLUDE_REMOTE )) || continue ;;
      *) continue ;;
    esac
    mp="${mp//\\040/ }"
    [[ -n "${seen[$mp]:-}" ]] && continue
    seen[$mp]=1
    REAL_MOUNTS+=("$mp")
  done < /proc/self/mounts
  (( ${#REAL_MOUNTS[@]} )) || REAL_MOUNTS=(/)
}

COLS=80
RESIZED=1
ROWS=24
measure() {
  COLS=$( { tput cols;  } 2>/dev/null || echo 80 )
  ROWS=$( { tput lines; } 2>/dev/null || echo 24 )
  [[ "$COLS" =~ ^[0-9]+$ ]] || COLS=80
  [[ "$ROWS" =~ ^[0-9]+$ ]] || ROWS=24
  (( COLS < 46 )) && COLS=46
  (( ROWS < 8 ))  && ROWS=8
  RESIZED=0
}
trap 'RESIZED=1' WINCH

FRAME=""
# Width-aware clipping: preserve complete SGR sequences, never split a
# multibyte character, conservatively count wide codepoints as two cells.
clip_line() {
  local src=$1 limit=$2 out='' ch token cp cw used=0 cut='' ell='…'
  local sgr=$'^\e\\[[0-9;]*m'
  (( ASCII )) && ell='~'
  while [[ -n "$src" ]]; do
    if [[ "$src" =~ $sgr ]]; then
      token=${BASH_REMATCH[0]}; out+="$token"; src=${src#"$token"}
      continue
    fi
    ch=${src:0:1}; src=${src:1}
    printf -v cp '%d' "'$ch"
    cw=1
    # Conservative double-width ranges, excluding the single-cell chart glyphs.
    if (( (cp >= 4352 && cp <= 4607) || (cp >= 11904 && cp <= 42191) ||
          (cp >= 44032 && cp <= 55203) || (cp >= 63744 && cp <= 64255) ||
          (cp >= 65040 && cp <= 65135) || (cp >= 65281 && cp <= 65376) ||
          (cp >= 65504 && cp <= 65510) || (cp >= 127744 && cp <= 129791) ||
          (cp >= 131072 && cp <= 262141) || cp == 11044 )); then cw=2; fi
    if (( used + cw > limit )); then
      printf '%s%s%s' "$cut" "$ell" "$RESET"; return
    fi
    out+="$ch"; used=$((used + cw))
    (( used < limit )) && cut=$out
  done
  printf '%s' "$out"
}
CLIP_SGR=$'\e\\[[0-9;]*m'
line() {
  local value="${1-}" plain
  if (( INTERACTIVE )); then
    # Fast path: most lines are width-budgeted already. Only lines whose
    # visible text comes near the edge pay for the per-character clipper
    # (and its subshell). The +2 margin covers a double-width glyph.
    plain=$value
    while [[ "$plain" =~ $CLIP_SGR ]]; do plain=${plain//"${BASH_REMATCH[0]}"/}; done
    # Clip to COLS-1: a character in the last column followed by ESC[K is
    # erased on xterm/VTE, and wraps early on terminals without deferred wrap.
    (( ${#plain} + 2 >= COLS )) && value=$(clip_line "$value" "$(( COLS - 1 ))")
  fi
  FRAME+="${value}${CLR}"$'\n'
}

rule() {
  local title="${1-}" w=$(( COLS - 2 )) i txt=""
  if [[ -n "$title" ]]; then
    txt="${TITLE}${title}${RESET}${MUTED}"
    local pad=$(( w - ${#title} - 3 ))
    (( pad < 0 )) && pad=0
    local dashes=""; for (( i = 0; i < pad; i++ )); do dashes+="$RULE"; done
    line "${MUTED}${RULE}${RULE}${RESET} ${txt} ${dashes}${RESET}"
  else
    local dashes=""; for (( i = 0; i < w; i++ )); do dashes+="$RULE"; done
    line "${MUTED}${dashes}${RESET}"
  fi
}

# label | bar | "used / total" — the bar flexes with the terminal width.
meter() {
  local label=$1 pct=$2 right=${3-} w
  w=$(( COLS - 12 - ${#right} - 8 ))
  (( w > 58 )) && w=58
  (( w < 10 )) && w=10
  line "$(printf '%s%-9s%s ' "$LABEL" "$label" "$RESET")$(bar "$pct" "$w") $(printf '%s%3d%%%s' "$VALUE" "$pct" "$RESET")  ${DIM}${right}${RESET}"
}

# Sections are rendered into separate buffers so the frame can be fitted to the
# terminal height, dropping the least important panels rather than overflowing.
sec_begin() { FRAME=""; }
sec_end() {   # $1 = buffer variable, $2 = line-count variable
  local nl="${FRAME//[!$'\n']/}"
  printf -v "$1" '%s' "$FRAME"
  printf -v "$2" '%d' "${#nl}"
}

HIST_SHOWN=0
declare -a G=() GC=() CTAB=() SER=()

# Plot one series into the dot grid. Consecutive samples are joined by filling
# the rows between them, so the result is a connected line rather than columns.
# $1 = fixed colour index, or -1 to colour each cell by its own value.
chart_draw() {
  local fixed=$1 kind=$2 h=$3 start=$4 shown=$5 maxv=$6
  local dw=$(( shown * SUBW )) dh=$(( h * SUBH ))
  local x i a b v y ylo yhi row cell bit idx yprev=-1
  for (( x = 0; x < dw; x++ )); do
    i=$(( start + x / SUBW ))
    if (( SUBW > 1 && x % SUBW )); then
      a=${SER[i]}; b=${SER[i+1]:-$a}; v=$(( (a + b) / 2 ))   # midpoint of the step
    else
      v=${SER[i]}
    fi
    y=$(( dh - 1 - v * (dh - 1) / maxv ))
    (( y < 0 )) && y=0
    (( y >= dh )) && y=$(( dh - 1 ))
    if   (( yprev < 0 ));    then ylo=$y;     yhi=$y
    elif (( yprev < y ));    then ylo=$yprev; yhi=$y
    else                          ylo=$y;     yhi=$yprev
    fi
    if (( fixed >= 0 )); then
      idx=$fixed
    else
      if [[ $kind == pct ]]; then (( idx = PAL_N ? v * PAL_N / 100 : 0 ))
      else                        (( idx = PAL_N ? v * PAL_N / maxv : 0 )); fi
      (( PAL_N && idx >= PAL_N )) && idx=$(( PAL_N - 1 ))
    fi
    for (( row = ylo; row <= yhi; row++ )); do
      cell=$(( (row / SUBH) * shown + x / SUBW ))
      bit=${BITS[(x % SUBW) * SUBH + row % SUBH]}
      G[cell]=$(( ${G[cell]:-0} | bit ))
      GC[cell]=$idx
    done
    yprev=$y
  done
}

# $1 label, $2 kind (pct|rate), $3 rows, $4.. metric ids (one or two)
hist_chart() {
  local label=$1 kind=$2 h=$3; shift 3
  local t=$WINDOW w n start shown i v maxv peak=0 cur=0 cur2=0
  local -a SA=() SB=() ANN=()
  local r c cell bits idx last out pre

  hist_series "$1" "$t"
  (( ${#HSER[@]} )) && SA=("${HSER[@]}")
  if (( $# > 1 )); then
    hist_series "$2" "$t"
    (( ${#HSER[@]} )) && SB=("${HSER[@]}")
  fi

  w=$(( COLS - 9 - 16 ))
  # NBUCK sealed buckets exactly span the window; the extra in-progress bucket
  # would otherwise make the chart claim more time than it covers.
  (( w > NBUCK )) && w=$NBUCK
  (( w < 16 )) && w=16
  n=${#SA[@]}
  start=0
  (( n > w )) && start=$(( n - w ))
  shown=$(( n - start ))
  HIST_SHOWN=$shown

  for (( i = start; i < n; i++ )); do
    v=${SA[i]};              (( v > peak )) && peak=$v
    v=${SB[i]:-0};           (( v > peak )) && peak=$v
  done
  (( n > 0 )) && cur=${SA[n-1]}
  (( ${#SB[@]} )) && cur2=${SB[${#SB[@]}-1]}
  # Autoscaled y-axis, floored so an idle machine does not look saturated.
  maxv=$peak
  if [[ $kind == pct ]]; then (( maxv < 10 )) && maxv=10
  else                        (( maxv < 1 )) && maxv=1; fi

  G=(); GC=(); CTAB=()
  if (( $# > 1 )); then
    CTAB=("$RX_COLOR" "$TX_COLOR")
    SER=("${SB[@]}"); chart_draw 1 "$kind" "$h" "$start" "$shown" "$maxv"
    SER=("${SA[@]}"); chart_draw 0 "$kind" "$h" "$start" "$shown" "$maxv"
    ANN=("${DIM}max $(human "$maxv")/s${RESET}"
         "${RX_COLOR}rx${RESET} ${DIM}$(human "$cur")/s${RESET}"
         "${TX_COLOR}tx${RESET} ${DIM}$(human "$cur2")/s${RESET}")
  else
    (( PAL_N )) && CTAB=("${PAL_CODE[@]}")
    SER=("${SA[@]}"); chart_draw -1 "$kind" "$h" "$start" "$shown" "$maxv"
    printf -v v '%s' "$(printf 'max %3d%%' "$maxv")"
    ANN=("${DIM}${v}${RESET}" "${DIM}$(printf 'now %3d%%' "$cur")${RESET}")
  fi

  for (( r = 0; r < h; r++ )); do          # row 0 is the top of the chart
    out=""; last=-1
    if (( shown < w )); then               # time not yet collected
      out+="${MUTED}"
      for (( i = shown; i < w; i++ )); do
        if (( r == h - 1 )); then out+="$GAP"; else out+=" "; fi
      done
      last=-2
    fi
    for (( c = 0; c < shown; c++ )); do
      cell=$(( r * shown + c ))
      bits=${G[cell]:-0}
      if (( bits == 0 )); then
        out+=" "                            # blank ink needs no colour change
      else
        idx=${GC[cell]}
        if (( idx != last )); then out+="${CTAB[idx]:-}"; last=$idx; fi
        out+="${CHART_CHARS[bits]}"
      fi
    done
    if (( r == 0 )); then printf -v pre '%s%-9s%s' "$LABEL" "$label" "$RESET"
    else                  printf -v pre '%9s' ""; fi
    line "${pre}${out}${RESET}  ${ANN[r]:-}"
  done
}

hist_panel() {   # $1 rows, $2 charts: costs 2 + $1 * $2 lines
  local h=$1 n=$2 span keys="" i
  rule "HISTORY"
                 hist_chart "cpu" pct  "$h" "$M_CPU"
  (( n >= 2 )) && hist_chart "mem" pct  "$h" "$M_MEM"
  (( n >= 3 )) && hist_chart "net" rate "$h" "$M_RX" "$M_TX"
  span=$(( TIER_SECS[WINDOW] / NBUCK ))
  (( span < 1 )) && span=1
  for (( i = 0; i < NTIER; i++ )); do
    if (( i == WINDOW )); then keys+="${VALUE}$(( i + 1 )):${TIER_NAME[i]}${RESET} "
    else keys+="${MUTED}$(( i + 1 )):${TIER_NAME[i]}${RESET} "; fi
  done
  line "  ${keys}${DIM} ${MID} $(fmt_dur "$span")/col ${MID} $(fmt_dur $(( HIST_SHOWN * span ))) shown ${MID} ${TIER_FILL[WINDOW]}/${NBUCK} buckets${RESET}"
}

proc_panel() {   # costs 2 + $1 lines
  local rows=$1 pid pcpu pmem comm
  rule "TOP PROCESSES"
  line "$(printf '%s  %-7s %-24s %8s %8s%s' "$MUTED" "PID" "COMMAND" "CPU%" "MEM%" "$RESET")"
  while read -r pid pcpu pmem comm; do
    [[ -n "${comm:-}" ]] || continue
    line "$(printf '  %s%-7s%s %-24s %s%8s%s %8s' "$VALUE" "$pid" "$RESET" "${comm:0:24}" "$ACCENT" "$pcpu" "$RESET" "$pmem")"
  done < <(ps -eo pid=,pcpu=,pmem=,comm= --sort=-pcpu 2>/dev/null | head -n "$rows")
}

# ---- VM identity: cached once at startup; IMDSv2 only -----------------------
clean_node_name() {
  local value
  # Remove complete ANSI CSI/OSC sequences and any remaining control bytes.
  value=$(printf '%s' "$1" | LC_ALL=C sed -E 's/\x1b\][^\x07\x1b]*(\x07|\x1b\\)//g; s/\x1b\[[0-?]*[ -/]*[@-~]//g; s/\x1b[@-_]//g' | LC_ALL=C tr -d '[:cntrl:]')
  [[ -n "${value//[[:space:]]/}" && "$value" != null ]] || return 1
  if (( ASCII )); then value=$(printf '%s' "$value" | LC_ALL=C tr -cd '[:print:]'); fi
  [[ -n "${value//[[:space:]]/}" ]] || return 1
  printf '%s' "${value:0:128}"
}

# Set IMDS_VALUE and status in the current shell; do not retry an unreachable
# link-local endpoint. No request for arbitrary metadata or credentials.
oci_metadata_name() {
  local field=$1 raw rc=0
  IMDS_VALUE=''
  case "$field" in
    hostname|displayName|shape|canonicalRegionName|availabilityDomain|faultDomain|shapeConfig|regionInfo/realmKey|state|timeCreated|agentConfig/monitoringDisabled|agentConfig/managementDisabled|agentConfig/allPluginsDisabled|id|compartmentId|image) ;;
    *) return 1 ;;
  esac
  case "$field" in id|compartmentId|image) (( SHOW_IDENTIFIERS )) || return 1 ;; esac
  if ! command -v curl >/dev/null 2>&1; then IMDS_STATUS='no curl'; return 1; fi
  raw=$(curl -q -fsS --noproxy '*' --connect-timeout 1 --max-time 3 --max-filesize 16384 \
    -H 'Authorization: Bearer Oracle' \
    "http://169.254.169.254/opc/v2/instance/$field" 2>/dev/null) || rc=$?
  if (( rc != 0 )); then
    case "$rc" in 7|28|6|5) IMDS_STATUS=unreachable ;; 22) IMDS_STATUS='HTTP error' ;; *) IMDS_STATUS="curl error $rc" ;; esac
    return 1
  fi
  if [[ "$field" == shapeConfig ]]; then
    raw=${raw//$'\n'/ }
    [[ "$raw" =~ ^[[:space:]]*\{.*\}[[:space:]]*$ ]] || { IMDS_STATUS='invalid shape config'; return 1; }
    IMDS_VALUE=$raw
  elif [[ "$field" == id || "$field" == compartmentId || "$field" == image ]]; then
    [[ "$raw" =~ ^ocid1\.[A-Za-z0-9._-]+$ ]] || { IMDS_STATUS='invalid identifier'; return 1; }
    IMDS_VALUE=$raw
  else
    IMDS_VALUE=$(clean_node_name "$raw") || { IMDS_STATUS='missing field'; return 1; }
  fi
  IMDS_STATUS=ok
}

init_node_identity() {
  local raw field target failures=0
  local -a fields=(hostname displayName shape canonicalRegionName availabilityDomain faultDomain)
  local -a targets=(OCI_HOSTNAME OCI_DISPLAY_NAME OCI_SHAPE OCI_REGION OCI_AD OCI_FD)
  local i
  raw=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || true)
  OS_HOSTNAME=$(clean_node_name "$raw") || OS_HOSTNAME=unknown
  OCI_HOSTNAME='' OCI_DISPLAY_NAME='' OCI_SHAPE='' OCI_REGION='' OCI_AD='' OCI_FD=''
  IMDS_STATUS=unknown
  IMDS_HOST_STATUS=unknown
  for (( i=0; i<${#fields[@]}; i++ )); do
    field=${fields[i]}; target=${targets[i]}
    if oci_metadata_name "$field"; then
      printf -v "$target" '%s' "$IMDS_VALUE"
    else
      (( failures++ ))
    fi
    (( i == 0 )) && IMDS_HOST_STATUS=$IMDS_STATUS
    case "$IMDS_STATUS" in unreachable|'no curl') break ;; esac
  done
  if [[ "$OCI_AD" =~ AD-([0-9]+)$ ]]; then OCI_AD="AD-${BASH_REMATCH[1]}"; fi
  if [[ "$OCI_FD" =~ FAULT-DOMAIN-([0-9]+)$ ]]; then OCI_FD="FD-${BASH_REMATCH[1]}"; fi
}

# ---- V4: startup-only configuration inventory -----------------------------
shape_number() {
  local json=$1 key=$2 value='' rest re scalar found=0 name token delim
  case "$key" in ocpus|memoryInGBs|networkingBandwidthInGbps|maxVnicAttachments) ;; *) return 1 ;; esac
  if command -v jq >/dev/null 2>&1; then
    value=$(jq -er --arg key "$key" 'if type == "object" then .[$key] | select(type == "number" and . >= 0) else empty end' <<< "$json" 2>/dev/null) || return 1
  else
    # Consume flat JSON properties, allowing unrelated strings, booleans and null.
    scalar='("([^"\\[:cntrl:]]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"|-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?|true|false|null)'
    re='^[[:space:]]*"([A-Za-z0-9_]+)"[[:space:]]*:[[:space:]]*'"$scalar"'[[:space:]]*([,}])'
    [[ "$json" =~ ^[[:space:]]*\{ ]] || return 1
    rest=${json#*\{}
    while [[ "$rest" =~ $re ]]; do
      name=${BASH_REMATCH[1]}; token=${BASH_REMATCH[2]}
      delim=${BASH_REMATCH[7]}; rest=${rest#"${BASH_REMATCH[0]}"}
      if [[ "$name" == "$key" ]]; then
        (( found == 0 )) || return 1
        found=1; value=$token
      fi
      if [[ "$delim" == '}' ]]; then
        [[ "$rest" =~ ^[[:space:]]*$ ]] || return 1
        break
      fi
    done
    [[ "${delim:-}" == '}' && "$found" == 1 ]] || return 1
  fi
  [[ "$value" =~ ^[0-9]+([.][0-9]+)?$ ]] || return 1
  if [[ "$value" == *.* ]]; then
    while [[ "$value" == *0 ]]; do value=${value%0}; done
    value=${value%.}
  fi
  printf '%s' "$value"
}

init_oci_details() {
  local i start=$SECONDS errors=0
  local -a fields=(shapeConfig regionInfo/realmKey state timeCreated agentConfig/monitoringDisabled agentConfig/managementDisabled agentConfig/allPluginsDisabled)
  local -a targets=(OCI_SHAPE_CONFIG OCI_REALM OCI_STATE OCI_CREATED_RAW OCI_MON_DISABLED OCI_MGMT_DISABLED OCI_ALL_DISABLED)
  OCI_SHAPE_CONFIG='' OCI_REALM='' OCI_STATE='' OCI_CREATED_RAW=''
  OCI_MON_DISABLED='' OCI_MGMT_DISABLED='' OCI_ALL_DISABLED=''
  OCI_ID='' OCI_COMPARTMENT='' OCI_IMAGE='' OCI_CREATED=''
  OCI_OCPUS='' OCI_RAM='' OCI_BANDWIDTH='' OCI_MAX_VNICS=''
  case "$IMDS_STATUS" in unreachable|'no curl') return ;; esac
  if (( SHOW_IDENTIFIERS )); then
    fields+=(id compartmentId image); targets+=(OCI_ID OCI_COMPARTMENT OCI_IMAGE)
  fi
  for (( i=0; i<${#fields[@]}; i++ )); do
    (( SECONDS - start >= 10 )) && break
    if oci_metadata_name "${fields[i]}"; then
      printf -v "${targets[i]}" '%s' "$IMDS_VALUE"; errors=0
    else
      (( errors++ ))
      case "$IMDS_STATUS" in unreachable|'no curl') break ;; esac
      (( errors >= 3 )) && break
    fi
  done
  if [[ -n "$OCI_SHAPE_CONFIG" ]]; then
    OCI_OCPUS=$(shape_number "$OCI_SHAPE_CONFIG" ocpus) || OCI_OCPUS=''
    OCI_RAM=$(shape_number "$OCI_SHAPE_CONFIG" memoryInGBs) || OCI_RAM=''
    OCI_BANDWIDTH=$(shape_number "$OCI_SHAPE_CONFIG" networkingBandwidthInGbps) || OCI_BANDWIDTH=''
    OCI_MAX_VNICS=$(shape_number "$OCI_SHAPE_CONFIG" maxVnicAttachments) || OCI_MAX_VNICS=''
  fi
  if [[ "$OCI_CREATED_RAW" =~ ^[0-9]{13}$ ]]; then
    OCI_CREATED=$(date -u -d "@$(( 10#$OCI_CREATED_RAW / 1000 ))" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || OCI_CREATED=''
  fi
}

os_pretty_name() {
  local key value file=/etc/os-release
  [[ -r "$file" ]] || file=/usr/lib/os-release
  [[ -r "$file" ]] || return 1
  while IFS='=' read -r key value; do
    [[ "$key" == PRETTY_NAME ]] || continue
    value=${value#\"}; value=${value%\"}
    value=${value#\'}; value=${value%\'}
    clean_node_name "$value"; return
  done < "$file"
  return 1
}

cpu_frequency_snapshot() {
  local path khz value
  for path in /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_cur_freq; do
    if [[ -r "$path" ]] && read -r khz < "$path" && [[ "$khz" =~ ^[0-9]+$ ]] && (( 10#$khz > 0 )); then
      printf '%d.%03d MHz (cpu0 sysfs)' "$((10#$khz / 1000))" "$((10#$khz % 1000))"; return
    fi
  done
  value=$(LC_ALL=C awk -F: '/^cpu MHz[[:space:]]*:/ {gsub(/[[:space:]]/,"",$2); if ($2 ~ /^[0-9]+([.][0-9]+)?$/ && $2>0) {print $2; exit}}' /proc/cpuinfo 2>/dev/null)
  [[ -n "$value" ]] && { printf '%s MHz (first reported CPU)' "$value"; return; }
  printf 'unavailable (guest does not expose frequency)'
}

init_guest_details() {
  local raw path name speed mtu state row
  OS_DISTRO=$(os_pretty_name) || OS_DISTRO=unknown
  OS_KERNEL=$(uname -r 2>/dev/null || true)
  OS_ARCH=$(uname -m 2>/dev/null || true)
  GUEST_VCPUS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)
  GUEST_RAM=$(LC_ALL=C awk '/^MemTotal:/ {printf "%.2f GiB",$2/1048576; exit}' /proc/meminfo 2>/dev/null)
  GUEST_SWAP=$(LC_ALL=C awk '/^SwapTotal:/ {printf "%.2f GiB",$2/1048576; exit}' /proc/meminfo 2>/dev/null)
  CPU_MODEL=$(LC_ALL=C awk -F: '/^(model name|Hardware|Processor)[[:space:]]*:/ {sub(/^[[:space:]]+/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null)
  CPU_VENDOR=$(LC_ALL=C awk -F: '/^(vendor_id|CPU implementer)[[:space:]]*:/ {sub(/^[[:space:]]+/,"",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null)
  CPU_TOPOLOGY='' CPU_MAX_FREQ='' GUEST_VIRT='' GUEST_BOOT=''
  if command -v lscpu >/dev/null 2>&1; then
    raw=$(LC_ALL=C lscpu 2>/dev/null || true)
    [[ -n "$CPU_MODEL" ]] || CPU_MODEL=$(awk -F: '/^Model name:/ {sub(/^[[:space:]]+/,"",$2); print $2; exit}' <<< "$raw")
    CPU_TOPOLOGY=$(awk -F: '/^Socket\(s\):|^Core\(s\) per socket:|^Thread\(s\) per core:/ {gsub(/^[[:space:]]+/,"",$2); printf "%s%s=%s", sep,$1,$2; sep="; "}' <<< "$raw")
    CPU_MAX_FREQ=$(awk -F: '/^CPU max MHz:/ {sub(/^[[:space:]]+/,"",$2); print $2; exit}' <<< "$raw")
    GUEST_VIRT=$(awk -F: '/^Hypervisor vendor:/ {sub(/^[[:space:]]+/,"",$2); print $2; exit}' <<< "$raw")
  fi
  CPU_MODEL=$(clean_node_name "$CPU_MODEL") || CPU_MODEL=unknown
  CPU_VENDOR=$(clean_node_name "$CPU_VENDOR") || CPU_VENDOR=unknown
  CPU_FREQ=$(cpu_frequency_snapshot)
  raw=$(LC_ALL=C awk '/^btime / {print $2; exit}' /proc/stat 2>/dev/null)
  if [[ "$raw" =~ ^[0-9]+$ ]]; then GUEST_BOOT=$(date -u -d "@$raw" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null) || GUEST_BOOT=''; fi
  NIC_ROWS=() DISK_ROWS=() GPU_ROWS=() IP_ROWS=()
  for path in /sys/class/net/*; do
    [[ -e "$path" ]] || continue
    name=${path##*/}; [[ "$name" != lo ]] || continue
    speed='' mtu='' state=''
    if [[ -r "$path/speed" ]]; then { read -r speed < "$path/speed"; } 2>/dev/null || speed=''; fi
    if [[ -r "$path/mtu" ]]; then read -r mtu < "$path/mtu" || mtu=''; fi
    if [[ -r "$path/operstate" ]]; then read -r state < "$path/operstate" || state=''; fi
    if [[ "$speed" =~ ^[0-9]+$ ]] && (( 10#$speed > 0 )); then speed="$speed Mbps"; else speed=unavailable; fi
    row=$(clean_node_name "$name | ${state:-?} | MTU ${mtu:-?} | link $speed") || continue
    NIC_ROWS+=("$row")
  done
  if command -v lsblk >/dev/null 2>&1; then
    while IFS= read -r row; do
      row=$(clean_node_name "$row") || continue
      DISK_ROWS+=("$row")
    done < <(LC_ALL=C lsblk -dn -o NAME,SIZE,TYPE,ROTA 2>/dev/null)
  fi
  if command -v lspci >/dev/null 2>&1; then
    while IFS= read -r row; do
      row=$(clean_node_name "$row") || continue
      GPU_ROWS+=("$row")
    done < <(LC_ALL=C lspci 2>/dev/null | grep -Ei 'VGA compatible controller|3D controller|Display controller')
  fi
  init_network_config
}

# Read local guest state only; no network probes or configuration writes.
network_clean() {
  local value
  value=$(printf '%s' "$1" | LC_ALL=C sed -E 's/\x1b\][^\x07\x1b]*(\x07|\x1b\\)//g; s/\x1b\[[0-?]*[ -/]*[@-~]//g; s/\x1b[@-_]//g' | LC_ALL=C tr -d '[:cntrl:]')
  [[ -n "$value" ]] || return 1
  printf '%s' "${value:0:4096}"
}

network_section() {
  local title=$1 raw row; shift
  NETWORK_CONFIG+=("$title")
  if ! raw=$(LC_ALL=C "$@" 2>/dev/null); then
    NETWORK_CONFIG+=("  unavailable (command failed)")
    return
  fi
  if [[ -z "$raw" ]]; then NETWORK_CONFIG+=("  none reported"); return; fi
  while IFS= read -r row; do
    # ip -o address lines append a literal backslash and lifetime metadata.
    # Drop only that suffix for address listings; leave route/rule text intact.
    case "$title" in IPv4\ addresses*|IPv6\ addresses*) row=${row%%\\*} ;; esac
    row=$(network_clean "$row") || continue
    NETWORK_CONFIG+=("  $row")
  done <<< "$raw"
}

# Read resolver files as inert text; never resolve names or invoke resolvectl.
resolver_section() {
  local title=$1 file=$2 raw row
  NETWORK_CONFIG+=("$title")
  if [[ ! -r "$file" ]]; then NETWORK_CONFIG+=("  unavailable"); return; fi
  if ! raw=$(LC_ALL=C awk '$1=="nameserver" || $1=="search" || $1=="domain" || $1=="options" {print}' "$file" 2>/dev/null); then
    NETWORK_CONFIG+=("  unavailable (read failed)"); return
  fi
  if [[ -z "$raw" ]]; then NETWORK_CONFIG+=("  none reported"); return; fi
  while IFS= read -r row; do
    row=$(network_clean "$row") || continue
    NETWORK_CONFIG+=("  $row")
  done <<< "$raw"
}

init_network_config() {
  local path name state mtu speed mac raw row
  NETWORK_CONFIG=(); NET_PRIMARY=''
  NETWORK_CONFIG+=("NETWORK CONFIGURATION | $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    "OCI configured shape bandwidth (not NIC speed): ${OCI_BANDWIDTH:-unavailable}$( [[ -n "${OCI_BANDWIDTH:-}" ]] && printf ' Gbps' )")
  if (( NETWORK_ONLY )); then
    NETWORK_CONFIG+=("  No IMDS queried in local-only report; use --network-info for OCI shape bandwidth.")
  fi
  NETWORK_CONFIG+=("Guest-visible interfaces (including virtual and loopback):")
  for path in /sys/class/net/*; do
    [[ -e "$path" ]] || continue
    name=${path##*/}; state='?'; mtu='?'; speed=''; mac=''
    [[ -r "$path/operstate" ]] && { read -r state < "$path/operstate" || state='?'; }
    [[ -r "$path/mtu" ]] && { read -r mtu < "$path/mtu" || mtu='?'; }
    if [[ -r "$path/speed" ]]; then { read -r speed < "$path/speed"; } 2>/dev/null || speed=''; fi
    [[ "$speed" =~ ^[1-9][0-9]*$ ]] && speed="$speed Mbps" || speed=unavailable
    row="$name | $state | MTU $mtu | link $speed"
    if (( NETWORK_INFO )); then
      [[ -r "$path/address" ]] && { read -r mac < "$path/address" || mac=''; }
      row+=" | MAC ${mac:-unavailable}"
    fi
    row=$(network_clean "$row") || continue
    NETWORK_CONFIG+=("  $row")
  done
  if (( ! NETWORK_INFO )); then
    NETWORK_CONFIG+=("IP/CIDR, MAC, routes, DNS and listeners hidden; start with --network-info or --network-details.")
    return
  fi
  if command -v ip >/dev/null 2>&1; then
    network_section "IPv4 addresses / CIDR (all scopes)" ip -o -4 addr show
    network_section "IPv6 addresses / CIDR (all scopes)" ip -o -6 addr show
    network_section "IPv4 routes / gateways / all tables" ip -o -4 route show table all
    network_section "IPv6 routes / gateways / all tables" ip -o -6 route show table all
    network_section "IPv4 policy routing rules" ip -o -4 rule show
    network_section "IPv6 policy routing rules" ip -o -6 rule show
    raw=$(LC_ALL=C ip -o -4 addr show scope global 2>/dev/null) || raw=''
    NET_PRIMARY=$(awk 'NR==1 {print $2 " " $4}' <<< "$raw")
    NET_PRIMARY=$(network_clean "$NET_PRIMARY") || NET_PRIMARY=''
    if [[ -z "$NET_PRIMARY" ]]; then
      raw=$(LC_ALL=C ip -o -6 addr show scope global 2>/dev/null) || raw=''
      NET_PRIMARY=$(awk 'NR==1 {print $2 " " $4}' <<< "$raw")
      NET_PRIMARY=$(network_clean "$NET_PRIMARY") || NET_PRIMARY=''
    fi
  else
    NETWORK_CONFIG+=("IP addresses, routes and rules unavailable (iproute2 ip not installed)")
  fi
  resolver_section "DNS resolver configuration (/etc/resolv.conf; no lookups)" /etc/resolv.conf
  if [[ -r /run/systemd/resolve/resolv.conf ]]; then
    resolver_section "systemd-resolved upstream resolver file (may omit per-link DNS)" /run/systemd/resolve/resolv.conf
  fi
  if command -v ss >/dev/null 2>&1; then
    network_section "Local listening TCP/UDP sockets (numeric)" ss -H -lntu
  else NETWORK_CONFIG+=("Listening sockets unavailable (ss not installed)"); fi
  NETWORK_CONFIG+=("Public/NAT IP, OCI VCN/subnet/NSG/security-list policy and cloud route tables are not inferred from guest data.")
}

network_rows() {
  NETWORK_LINES=("${NETWORK_CONFIG[@]}"
    "LIVE INTERFACE COUNTERS (/proc/net/dev; bytes, packets, errors, drops)"
    "Rates: n/a for first sample, resets or new interfaces."
    "Dashboard totals exclude loopback and common virtual interface names.")
  local row rx tx rx_h tx_h packets formatted prefix suffix
  for row in "${NET_COUNTER_ROWS[@]}"; do
    # Preserve exact bytes/s and add readable binary-unit rates only when
    # rendering details (not every dashboard sampling interval).
    if [[ "$row" =~ ^(.+)\ \|\ RX\ ([0-9]+|n/a)\ B/s\ \|\ TX\ ([0-9]+|n/a)\ B/s$ ]]; then
      rx=${BASH_REMATCH[2]}; tx=${BASH_REMATCH[3]}
      rx_h='n/a'; tx_h='n/a'
      [[ "$rx" == n/a ]] || rx_h="$(human "$rx")/s"
      [[ "$tx" == n/a ]] || tx_h="$(human "$tx")/s"
      row+=" (RX $rx_h | TX $tx_h; binary units)"
    elif [[ "$row" =~ ^(.*\|\ packets\ )([0-9]+)(\ \|.*)$ ]]; then
      prefix=${BASH_REMATCH[1]}; packets=${BASH_REMATCH[2]}; suffix=${BASH_REMATCH[3]}
      formatted=''
      while (( ${#packets} > 3 )); do
        formatted=",${packets: -3}$formatted"; packets=${packets:0:${#packets}-3}
      done
      row="$prefix$packets$formatted$suffix"
    fi
    NETWORK_LINES+=("$row")
  done
  (( ${#NET_COUNTER_ROWS[@]} )) || NETWORK_LINES+=("  unavailable")
}

render_network() {
  network_rows
  local room=$((ROWS-3)) total=${#NETWORK_LINES[@]} i
  ((room<1)) && room=1
  ((NETWORK_OFFSET>total-room)) && NETWORK_OFFSET=$((total-room))
  ((NETWORK_OFFSET<0)) && NETWORK_OFFSET=0
  FRAME=''
  line "${TITLE}NETWORK | ${OCI_DISPLAY_NAME:-$OS_HOSTNAME}${RESET}"
  for ((i=NETWORK_OFFSET;i<total && i<NETWORK_OFFSET+room;i++)); do line "${NETWORK_LINES[i]}"; done
  line "${MUTED}n monitor | r refresh config | j/k scroll | q quit | $((NETWORK_OFFSET+1))/$total${RESET}"
}

build_inventory() {
  local row
  DETAIL_LINES=(
    "VM INVENTORY | v$VERSION"
    "OCI instance: ${OCI_DISPLAY_NAME:-unavailable}"
    "OCI hostname: ${OCI_HOSTNAME:-unavailable (IMDS: $IMDS_HOST_STATUS)}"
    "OS hostname: $OS_HOSTNAME"
    "Shape: ${OCI_SHAPE:-unavailable}"
    "Region: ${OCI_REGION:-unavailable} | Realm: ${OCI_REALM:-unavailable}"
    "Placement: ${OCI_AD:-?} / ${OCI_FD:-?}"
    "OCI lifecycle: ${OCI_STATE:-unavailable}"
    "OCI created UTC: ${OCI_CREATED:-unavailable}"
    "Allocated OCPUs: ${OCI_OCPUS:-unavailable}"
    "Allocated memory (GB): ${OCI_RAM:-unavailable}"
    "Configured network (Gbps): ${OCI_BANDWIDTH:-unavailable}"
    "Maximum VNIC attachments: ${OCI_MAX_VNICS:-unavailable}"
    "OCI agent monitoring disabled: ${OCI_MON_DISABLED:-unavailable}"
    "OCI agent management disabled: ${OCI_MGMT_DISABLED:-unavailable}"
    "OCI agent all plugins disabled: ${OCI_ALL_DISABLED:-unavailable}"
    "LINUX / HARDWARE"
    "OS: $OS_DISTRO"
    "Kernel: ${OS_KERNEL:-unavailable}"
    "Architecture: ${OS_ARCH:-unavailable}"
    "CPU model: $CPU_MODEL"
    "CPU vendor/implementer: $CPU_VENDOR"
    "OS-visible online vCPUs: ${GUEST_VCPUS:-unavailable}"
    "Guest CPU topology: ${CPU_TOPOLOGY:-unavailable}"
    "CPU frequency at startup: $CPU_FREQ"
    "Guest-reported max MHz: ${CPU_MAX_FREQ:-unavailable}"
    "Hypervisor vendor: ${GUEST_VIRT:-unavailable}"
    "Guest usable RAM: ${GUEST_RAM:-unavailable}"
    "Guest swap: ${GUEST_SWAP:-unavailable}"
    "Guest boot UTC: ${GUEST_BOOT:-unavailable}"
    "NETWORK INTERFACES (guest link speed, not OCI bandwidth)"
  )
  if (( ${#NIC_ROWS[@]} )); then for row in "${NIC_ROWS[@]}"; do DETAIL_LINES+=("$row"); done
  else DETAIL_LINES+=("unavailable"); fi
  DETAIL_LINES+=("${NETWORK_CONFIG[@]}" "BLOCK DEVICES (name / size / type / rotational)")
  if (( ${#DISK_ROWS[@]} )); then for row in "${DISK_ROWS[@]}"; do DETAIL_LINES+=("$row"); done
  else DETAIL_LINES+=("unavailable (lsblk absent or no devices)"); fi
  DETAIL_LINES+=("PCI DISPLAY / GPU DEVICES")
  if (( ${#GPU_ROWS[@]} )); then for row in "${GPU_ROWS[@]}"; do DETAIL_LINES+=("$row"); done
  else DETAIL_LINES+=("none reported / lspci unavailable"); fi
  if (( SHOW_IDENTIFIERS )); then
    DETAIL_LINES+=("SENSITIVE IDENTIFIERS (opt-in)" "Instance OCID: ${OCI_ID:-unavailable}" "Compartment OCID: ${OCI_COMPARTMENT:-unavailable}" "Image OCID: ${OCI_IMAGE:-unavailable}")
  fi
  DETAIL_LINES+=("Configuration captured at startup; restart to refresh." "No credentials, custom metadata, user data or SSH keys collected.")
}

render_details() {
  local room=$(( ROWS - 3 )) total=${#DETAIL_LINES[@]} i
  (( room < 1 )) && room=1
  if (( DETAIL_OFFSET > total - room )); then DETAIL_OFFSET=$(( total - room )); fi
  (( DETAIL_OFFSET < 0 )) && DETAIL_OFFSET=0
  FRAME=''
  line "${TITLE}VM INVENTORY | ${OCI_DISPLAY_NAME:-$OS_HOSTNAME}${RESET}"
  for (( i=DETAIL_OFFSET; i<total && i<DETAIL_OFFSET+room; i++ )); do
    line "${DETAIL_LINES[i]}"
  done
  line "${MUTED}d monitor | j/k scroll | q quit | $(( DETAIL_OFFSET+1 ))/$total${RESET}"
}

render() {
  local up load1 load5 load15 procs temp clock
  read -r up _ < /proc/uptime
  read -r load1 load5 load15 procs _ < /proc/loadavg
  temp=$(read_temp)
  if (( INTERACTIVE )); then clock=$(date '+%H:%M:%S')
  else clock=$(date -u '+%Y-%m-%dT%H:%M:%SZ'); fi

  local S_HEAD S_CPU S_CORE S_HIST S_MEM S_DISK S_NET S_PROC S_FOOT
  local N_HEAD N_CPU N_CORE N_HIST N_MEM N_DISK N_NET N_PROC N_FOOT

  # ---- header
  sec_begin
  if [[ -n "$OCI_DISPLAY_NAME" ]]; then
    line "${BOLD}${TITLE} ${DOT} OCI INSTANCE: ${OCI_DISPLAY_NAME}${RESET}"
  else
    line "${BOLD}${TITLE} ${DOT} VM NODE: ${OCI_HOSTNAME:-$OS_HOSTNAME}${RESET}"
  fi
  if [[ -n "$ROOT_FS_ROW" ]]; then storage_line "$ROOT_FS_ROW"
  else line "${LABEL}Disk /${RESET}: usage unavailable"; fi
  line "  ${LABEL}OCI HOSTNAME:${RESET} ${VALUE}${OCI_HOSTNAME:-unavailable (IMDS: $IMDS_HOST_STATUS)}${RESET}"
  line "  ${LABEL}OS HOSTNAME:${RESET} ${VALUE}${OS_HOSTNAME}${RESET}"
  if [[ -n "$OCI_SHAPE$OCI_REGION$OCI_AD$OCI_FD" ]]; then
    line "  ${LABEL}shape${RESET} ${OCI_SHAPE:-?}  ${LABEL}region${RESET} ${OCI_REGION:-?}  ${OCI_AD:-AD-?}  ${OCI_FD:-FD-?}"
  fi
  # Static inventory (also under d) only when there is room to spare.
  if (( ! INTERACTIVE || ROWS >= 45 )); then
    line "  ${LABEL}OS:${RESET} $OS_DISTRO | ${OS_ARCH:-?}"
    line "  ${LABEL}Kernel:${RESET} ${OS_KERNEL:-unavailable}"
    line "  ${LABEL}CPU:${RESET} $CPU_MODEL"
    line "  ${LABEL}Speed (startup):${RESET} $CPU_FREQ"
    if [[ -n "$OCI_OCPUS$OCI_RAM$OCI_BANDWIDTH" ]]; then
      line "  ${LABEL}OCI:${RESET} ${OCI_OCPUS:-?} OCPU | ${OCI_RAM:-?} GB | ${OCI_BANDWIDTH:-?} Gbps"
    fi
  else
    line "  ${LABEL}OS:${RESET} $OS_DISTRO | ${OS_KERNEL:-?} | d details"
  fi
  if (( ! INTERACTIVE )); then
    line "  UTC: $clock"
    clock=''
  fi
  line "  ${LABEL}up${RESET} ${VALUE}$(fmt_uptime "$up")${RESET}   ${LABEL}load${RESET} ${VALUE}${load1} ${load5} ${load15}${RESET}   ${LABEL}tasks${RESET} ${VALUE}${procs}${RESET}$( [[ -n $temp ]] && printf '   %stemp%s %s%s°C%s' "$LABEL" "$RESET" "$ACCENT" "$temp" "$RESET" )   ${DIM}${clock}${RESET}"
  sec_end S_HEAD N_HEAD

  # ---- CPU
  local cores=$(( NCPU - 1 ))
  sec_begin
  rule "CPU"
  meter "total" "${CPU_PCT[0]:-0}" "$cores vCPU$( (( cores == 1 )) || printf s )"
  line "  ${LABEL}iowait${RESET} ${VALUE}${CPU_IOWAIT}%${RESET}  ${LABEL}steal${RESET} ${VALUE}${CPU_STEAL}%${RESET}"
  (( INTERACTIVE )) || line "  load 1/5/15m: $load1 / $load5 / $load15"   # status line has it on screen
  if (( D_VALID > 0 )); then
    line "  disk R $D_R_IOPS ops/s | W $D_W_IOPS ops/s"
    line "  disk R $(human "$D_R_BPS")/s | W $(human "$D_W_BPS")/s"
  else
    line "  disk I/O: unavailable / warming up"
  fi
  sec_end S_CPU N_CPU

  sec_begin
  if (( cores > 0 )); then
    local percol=24 ncol row rows c idx out
    ncol=$(( COLS / percol )); (( ncol < 1 )) && ncol=1; (( ncol > 4 )) && ncol=4
    rows=$(( (cores + ncol - 1) / ncol ))
    for (( row = 0; row < rows; row++ )); do
      out=""
      for (( c = 0; c < ncol; c++ )); do
        idx=$(( c * rows + row + 1 ))
        (( idx <= cores )) || continue
        out+="$(printf '%s%3s%s ' "$MUTED" "c$(( idx - 1 ))" "$RESET")"
        out+="$(bar "${CPU_PCT[idx]:-0}" 12)"
        out+="$(printf ' %s%3d%%%s  ' "$DIM" "${CPU_PCT[idx]:-0}" "$RESET")"
      done
      line "$out"
    done
  fi
  sec_end S_CORE N_CORE

  # ---- memory
  sec_begin
  rule "MEMORY"
  meter "ram" "$(pct_of "$MEM_USED" "$MEM_TOTAL")" "$(human "$MEM_USED") / $(human "$MEM_TOTAL")"
  if (( SWAP_TOTAL > 0 )); then
    meter "swap" "$(pct_of "$SWAP_USED" "$SWAP_TOTAL")" "$(human "$SWAP_USED") / $(human "$SWAP_TOTAL")"
  else
    line "$(printf '%s%-9s%s %s' "$LABEL" "swap" "$RESET" "${DIM}not configured${RESET}")"
  fi
  line "$(printf '%s%-9s%s %s%s%s   %sbuffers + reclaimable page cache%s' "$LABEL" "cache" "$RESET" "$VALUE" "$(human "$MEM_CACHE")" "$RESET" "$DIM" "$RESET")"
  sec_end S_MEM N_MEM

  # ---- additional filesystems; root usage is always in the header.
  local fsrow other_fs=0
  other_fs=${#FS_ROWS[@]}
  [[ -n "$ROOT_FS_ROW" ]] && (( other_fs-- ))

  # ---- network
  sec_begin
  if [[ -n "$NET_PRIMARY" ]]; then rule "NETWORK | $NET_PRIMARY | n details"
  else rule "NETWORK | n details"; fi
  if (( NET_IFACES == 0 )); then
    line "${DIM}  no physical interfaces found (loopback and virtual devices are excluded)${RESET}"
  else
    local nw=$(( COLS / 3 )); (( nw > 30 )) && nw=30; (( nw < 10 )) && nw=10
    # Scale the live bar against 12 MiB/s so ordinary traffic stays legible.
    local rxp=$(( RX_RATE / 125829 )) txp=$(( TX_RATE / 125829 ))
    line "$(printf '%s%-9s%s ' "$LABEL" "down" "$RESET")$(bar "$rxp" "$nw") $(printf '%s%9s/s%s  %stotal %s%s' "$VALUE" "$(human "$RX_RATE")" "$RESET" "$DIM" "$(human "$RX_TOTAL")" "$RESET")"
    line "$(printf '%s%-9s%s ' "$LABEL" "up" "$RESET")$(bar "$txp" "$nw") $(printf '%s%9s/s%s  %stotal %s%s' "$VALUE" "$(human "$TX_RATE")" "$RESET" "$DIM" "$(human "$TX_TOTAL")" "$RESET")"
  fi
  sec_end S_NET N_NET

  # ---- footer
  sec_begin
  line "${MUTED}  q quit | m metrics | d inventory | n network${RESET}${DIM} ${MID} 1-5 history ${MID} refresh ${INTERVAL}s ${MID} v${VERSION}${RESET}"
  sec_end S_FOOT N_FOOT

  # ---- fit to the terminal: root capacity is reserved in the header.
  # Prioritize additional filesystems and network before charts/processes.
  local budget=$(( ROWS - 1 ))
  (( INTERACTIVE )) || budget=9999
  local avail=$(( budget - N_HEAD - N_CPU - N_MEM - N_FOOT ))
  local hrows=0 hcharts=0 prows=0 show_net=0 show_disk=0 show_core=0 disk_rows=0 fs_more=0 fs_cap=5
  # Root is always in the header. Other filesystems get up to 5 rows on tall
  # terminals but only 2 below 40 rows, so CPU history still fits; m lists all.
  (( INTERACTIVE && ROWS < 40 )) && fs_cap=2
  if (( other_fs > 0 && avail >= 2 )); then
    disk_rows=$(( avail - 1 ))
    (( INTERACTIVE && disk_rows > fs_cap )) && disk_rows=$fs_cap
    (( disk_rows > other_fs )) && disk_rows=$other_fs
    fs_more=$(( other_fs - disk_rows ))
    (( fs_more > 0 && avail < disk_rows + 2 )) && fs_more=0
    show_disk=1; avail=$(( avail - disk_rows - 1 - (fs_more > 0) ))
  fi
  (( avail >= N_NET )) && { show_net=1; avail=$((avail-N_NET)); }
  if (( avail >= N_CORE + 3 )); then show_core=1; avail=$((avail-N_CORE)); fi
  (( avail >= 3 )) && { hrows=1; hcharts=1; avail=$((avail-3)); }
  (( avail >= 5 )) && { prows=3; avail=$((avail-5)); }
  while (( hcharts && hcharts < 3 && avail >= hrows )); do ((hcharts++)); avail=$((avail-hrows)); done
  while (( prows > 0 && prows < 6 && avail >= 1 )); do ((prows++,avail--)); done
  while (( hrows > 0 && hrows < CHART_ROWS && avail >= hcharts )); do ((hrows++)); avail=$((avail-hcharts)); done

  sec_begin
  if (( show_disk )); then
    rule "DISK USAGE (U used / F free / T total)"
    storage_rows "$disk_rows"
    (( fs_more > 0 )) && line "${DIM}  +${fs_more} more filesystem$( (( fs_more == 1 )) || printf s ) ${MID} press m${RESET}"
  fi
  sec_end S_DISK N_DISK

  sec_begin; (( hcharts )) && hist_panel "$hrows" "$hcharts"; sec_end S_HIST N_HIST
  sec_begin; (( prows ))   && proc_panel "$prows";            sec_end S_PROC N_PROC

  # NB: never assemble panels through $(...) -- it strips the trailing newline
  # and welds the next panel onto the last line.
  local cpu_part="$S_CPU"
  (( show_core )) && cpu_part+="$S_CORE"
  local -a parts=("$S_HEAD" "$cpu_part" "$S_MEM")
  (( show_disk )) && parts+=("$S_DISK")
  (( show_net ))  && parts+=("$S_NET")
  (( hcharts ))   && parts+=("$S_HIST")
  (( prows ))     && parts+=("$S_PROC")
  parts+=("$S_FOOT")

  local sep="" i
  (( avail >= ${#parts[@]} - 1 )) && sep="${CLR}"$'\n'
  FRAME="${parts[0]}"
  for (( i = 1; i < ${#parts[@]}; i++ )); do FRAME+="${sep}${parts[i]}"; done
  if (( ! INTERACTIVE )); then
    metric_rows
    for fsrow in "${METRIC_LINES[@]}"; do line "$fsrow"; done
    network_rows
    for fsrow in "${NETWORK_LINES[@]}"; do line "$fsrow"; done
  fi
  trim_frame "$budget"
}

trim_frame() {   # last resort on a very short terminal
  local max=$1 out="" n=0 rest="$FRAME" ln
  while (( n < max )) && [[ -n "$rest" ]]; do
    if [[ "$rest" != *$'\n'* ]]; then out+="$rest"; break; fi
    ln="${rest%%$'\n'*}"; rest="${rest#*$'\n'}"
    out+="$ln"$'\n'; (( n++ ))
  done
  FRAME="$out"
}

# --------------------------------------------------------------------- main ---
cleanup() {
  local rc=$?
  trap - EXIT INT TERM HUP
  if (( INTERACTIVE )); then printf '%s[?25h%s[?1049l' "$ESC" "$ESC"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT      # 128 + SIGINT
trap 'exit 143' TERM     # 128 + SIGTERM
trap 'exit 129' HUP      # 128 + SIGHUP

if (( INTERACTIVE )); then printf '%s[?1049h%s[?25l' "$ESC" "$ESC"; fi

# Standalone local network report needs no OCI IMDS request.
if (( NETWORK_ONLY )); then
  init_network_config
  sample_net
  sleep "$INTERVAL"
  sample_net
  network_rows
  printf '%s\n' "${NETWORK_LINES[@]}"
  exit 0
fi

# Resolve VM names once; no metadata calls are made during redraws.
printf 'Resolving OCI instance metadata...\n' >&2
init_node_identity
init_oci_details
init_guest_details
build_inventory
if (( DETAIL_ONLY )); then
  printf 'UTC: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  printf '%s\n' "${DETAIL_LINES[@]}"
  exit 0
fi

# Prime the counters so the first painted frame shows real deltas, not a spike.
hist_init
scan_mounts
sample_cpu; sample_net; sample_disk_io
sleep "$INTERVAL"

frames=0
painted=0
redraw=0        # set when a keypress only changes the view, not the data
while :; do
  (( RESIZED )) && measure
  if (( redraw )); then
    redraw=0
  else
    (( frames % 10 == 0 )) && scan_mounts
    sample_cpu; sample_mem; sample_net; sample_disk_io; sample_filesystems
    hist_push "${CPU_PCT[0]:-0}" "$(pct_of "$MEM_USED" "$MEM_TOTAL")" "$RX_RATE" "$TX_RATE"
    (( ++frames ))
  fi

  if (( NETWORK_MODE )); then render_network
  elif (( DETAIL_MODE )); then render_details
  elif (( METRIC_MODE )); then render_metrics
  else render; fi
  if (( INTERACTIVE )); then
    printf '%s[H%s%s[J' "$ESC" "$FRAME" "$ESC"
  else
    (( painted > 0 )) && printf '\n'
    printf '%s' "$FRAME"
  fi
  (( ++painted ))

  if (( MAXFRAMES > 0 && frames >= MAXFRAMES )); then break; fi

  if (( INTERACTIVE )) && [[ -t 0 ]]; then
    if read -rsn1 -t "$INTERVAL" key 2>/dev/null; then
      case "$key" in
        q|Q)          break ;;
        d|D)          DETAIL_MODE=$(( 1 - DETAIL_MODE )); METRIC_MODE=0; NETWORK_MODE=0; DETAIL_OFFSET=0; redraw=1 ;;
        m|M)          METRIC_MODE=$(( 1 - METRIC_MODE )); DETAIL_MODE=0; NETWORK_MODE=0; METRIC_OFFSET=0; redraw=1 ;;
        n|N)          NETWORK_MODE=$((1-NETWORK_MODE)); DETAIL_MODE=0; METRIC_MODE=0; NETWORK_OFFSET=0; redraw=1 ;;
        r|R)          if (( NETWORK_MODE )); then init_network_config; build_inventory; redraw=1; fi ;;
        j|J)          if (( NETWORK_MODE )); then ((NETWORK_OFFSET++)); redraw=1; elif (( DETAIL_MODE )); then (( DETAIL_OFFSET++ )); redraw=1; elif (( METRIC_MODE )); then (( METRIC_OFFSET++ )); redraw=1; fi ;;
        k|K)          if (( NETWORK_MODE && NETWORK_OFFSET > 0 )); then ((NETWORK_OFFSET--)); redraw=1; elif (( DETAIL_MODE && DETAIL_OFFSET > 0 )); then (( DETAIL_OFFSET-- )); redraw=1; elif (( METRIC_MODE && METRIC_OFFSET > 0 )); then (( METRIC_OFFSET-- )); redraw=1; fi ;;
        [1-5])        WINDOW=$(( key - 1 )); redraw=1 ;;
        ','|'<')      WINDOW=$(( (WINDOW - 1 + NTIER) % NTIER )); redraw=1 ;;
        '.'|'>')      WINDOW=$(( (WINDOW + 1) % NTIER )); redraw=1 ;;
      esac
    fi
  else
    sleep "$INTERVAL"
  fi
done
