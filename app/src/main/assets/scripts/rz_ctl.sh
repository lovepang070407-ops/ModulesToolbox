#!/system/bin/sh

unset LD_PRELOAD LD_LIBRARY_PATH
export PATH="/system/bin:/system/xbin:/vendor/bin:$PATH"

MODROOT="/data/adb/modules"
CORE_ID="zygisksu"
MODDIR="$MODROOT/$CORE_ID"
WORKDIR="/data/system_de/0/.nz"
PAYLOAD="${RS_PAYLOAD:-$(cd "$(dirname "$0")/.." && pwd)}"
MON_LOG="$PAYLOAD/stage.log"
REBOOT_LOG="$PAYLOAD/last_inject.log"
LOADED_STAMP="$PAYLOAD/.loaded_mods"
VFS_RULES="$PAYLOAD/vfs.rules"
SE_DELTA="$PAYLOAD/se_delta.rules"
SE_DELTA_NEW="$PAYLOAD/se_delta.new"
SE_DELTA_BOOT="$PAYLOAD/.se_delta_boot"
VFS_HASH_FILE="$PAYLOAD/.vfs_hash"
VFS_STATE_FILE="$PAYLOAD/.vfs_state"
OVL_LIST="$PAYLOAD/.ovl_mounts"
SU_STATE="${RS_SU_STATE:-/data/adb/.rs_st}"
RS_BIN_DIR="$SU_STATE/bin"
SU_ALLOW_FILE="$SU_STATE/allow.uids"
SU_DIR_FILE="$SU_STATE/dir_name"
SU_SOCK_FILE="$SU_STATE/sock_name"
SU_PID_FILE="$SU_STATE/rs_sud.pid"
D2O_DIR_FILE="$SU_STATE/d2o_dir"
VFS_STAGE_DIR_FILE="$SU_STATE/vfs_dir"
VFS_NEW_LIST="$PAYLOAD/.vfs_new_paths"
VFS_PREV_NEW="$PAYLOAD/.vfs_prev_new"
SELF_UID_FILE="$SU_STATE/self.uid"
HIDE_ZW_FILE="$SU_STATE/hide_zw"
HIDE_UIDS_FILE="$SU_STATE/hide_uids"
SPOOF_STAT_FILE="$SU_STATE/spoof_stat"
HIDE_MOUNTS_FILE="$SU_STATE/hide_mounts"
SE_MODE_FILE="$SU_STATE/se_mode"
TRACE_LOG="$SU_STATE/rs_trace.log"
TRACE_PREV="$SU_STATE/rs_trace.prev.log"
TRACE_EN_FILE="$SU_STATE/trace_enabled"
SKIP_NYA_FILE="$SU_STATE/skip_nya"
SKIP_SEPOLICY_FILE="$SU_STATE/skip_sepolicy"
SKIP_VFS_FILE="$SU_STATE/skip_vfs"
SU_LOG="$PAYLOAD/sud.log"
SOFT_REBOOT_SH="$PAYLOAD/soft_reboot.sh"

mkdir -p "$PAYLOAD" "$SU_STATE" 2>/dev/null || true
chmod 0700 "$PAYLOAD" "$SU_STATE" 2>/dev/null || true
chown 0:0 "$SU_STATE" 2>/dev/null || true

if [ -n "${RS_SELF_UID:-}" ]; then
  printf '%s' "$RS_SELF_UID" > "$SELF_UID_FILE" 2>/dev/null || true
  chmod 0600 "$SELF_UID_FILE" 2>/dev/null || true
fi
if [ "${RS_HIDE_ZW:-}" = "0" ] || [ "${RS_HIDE_ZW:-}" = "1" ]; then
  printf '%s' "$RS_HIDE_ZW" > "$HIDE_ZW_FILE" 2>/dev/null || true
  chmod 0600 "$HIDE_ZW_FILE" 2>/dev/null || true
fi
if [ "${RS_HIDE_UIDS:-}" = "0" ] || [ "${RS_HIDE_UIDS:-}" = "1" ]; then
  printf '%s' "$RS_HIDE_UIDS" > "$HIDE_UIDS_FILE" 2>/dev/null || true
  chmod 0600 "$HIDE_UIDS_FILE" 2>/dev/null || true
fi
if [ "${RS_SPOOF_STAT:-}" = "0" ] || [ "${RS_SPOOF_STAT:-}" = "1" ]; then
  printf '%s' "$RS_SPOOF_STAT" > "$SPOOF_STAT_FILE" 2>/dev/null || true
  chmod 0600 "$SPOOF_STAT_FILE" 2>/dev/null || true
fi
if [ "${RS_HIDE_MOUNTS:-}" = "0" ] || [ "${RS_HIDE_MOUNTS:-}" = "1" ]; then
  printf '%s' "$RS_HIDE_MOUNTS" > "$HIDE_MOUNTS_FILE" 2>/dev/null || true
  chmod 0600 "$HIDE_MOUNTS_FILE" 2>/dev/null || true
fi
case "${RS_SE_MODE:-}" in
  bl_fast|kprobe|none)
    printf '%s' "$RS_SE_MODE" > "$SE_MODE_FILE" 2>/dev/null || true
    chmod 0600 "$SE_MODE_FILE" 2>/dev/null || true
    ;;
esac

if [ "${RS_TRACE_LOG:-}" = "0" ] || [ "${RS_TRACE_LOG:-}" = "1" ]; then
  printf '%s' "$RS_TRACE_LOG" > "$TRACE_EN_FILE" 2>/dev/null || true
  chmod 0600 "$TRACE_EN_FILE" 2>/dev/null || true
fi
if [ "${RS_SKIP_NYA:-}" = "0" ] || [ "${RS_SKIP_NYA:-}" = "1" ]; then
  printf '%s' "$RS_SKIP_NYA" > "$SKIP_NYA_FILE" 2>/dev/null || true
  chmod 0600 "$SKIP_NYA_FILE" 2>/dev/null || true
fi
if [ "${RS_SKIP_SEPOLICY:-}" = "0" ] || [ "${RS_SKIP_SEPOLICY:-}" = "1" ]; then
  printf '%s' "$RS_SKIP_SEPOLICY" > "$SKIP_SEPOLICY_FILE" 2>/dev/null || true
  chmod 0600 "$SKIP_SEPOLICY_FILE" 2>/dev/null || true
fi
if [ "${RS_SKIP_VFS:-}" = "0" ] || [ "${RS_SKIP_VFS:-}" = "1" ]; then
  printf '%s' "$RS_SKIP_VFS" > "$SKIP_VFS_FILE" 2>/dev/null || true
  chmod 0600 "$SKIP_VFS_FILE" 2>/dev/null || true
fi

CMD="${1:-status}"
ARG2="${2:-}"
ARG3="${3:-}"
ARG4="${4:-}"
ARG5="${5:-}"
ARG6="${6:-}"

read_hide_zw_flag() {
  _v=$(cat "$HIDE_ZW_FILE" 2>/dev/null | tr -cd '01')
  [ "$_v" = "1" ] && echo "1" || echo "0"
}

read_hide_uids_flag() {
  _v=$(cat "$HIDE_UIDS_FILE" 2>/dev/null | tr -cd '01')
  [ "$_v" = "1" ] && echo "1" || echo "0"
}

read_spoof_stat_flag() {
  _v=$(cat "$SPOOF_STAT_FILE" 2>/dev/null | tr -cd '01')
  [ "$_v" = "1" ] && echo "1" || echo "0"
}

read_hide_mounts_flag() {
  _v=$(cat "$HIDE_MOUNTS_FILE" 2>/dev/null | tr -cd '01')
  [ "$_v" = "0" ] && echo "0" || echo "1"
}

read_se_mode_cfg() {
  _v=$(cat "$SE_MODE_FILE" 2>/dev/null | tr -d ' \r\n')
  case "$_v" in
    bl_fast|kprobe|none) printf '%s' "$_v" ;;
    *) printf 'none' ;;
  esac
}

read_trace_flag() {
  _v=$(cat "$TRACE_EN_FILE" 2>/dev/null | tr -cd '01')
  [ "$_v" = "0" ] && echo "0" || echo "1"
}

read_skip_nya_flag() {
  _v=$(cat "$SKIP_NYA_FILE" 2>/dev/null | tr -cd '01')
  [ "$_v" = "1" ] && echo "1" || echo "0"
}

read_skip_sepolicy_flag() {
  _v=$(cat "$SKIP_SEPOLICY_FILE" 2>/dev/null | tr -cd '01')
  [ "$_v" = "1" ] && echo "1" || echo "0"
}

read_skip_vfs_flag() {
  _v=$(cat "$SKIP_VFS_FILE" 2>/dev/null | tr -cd '01')
  [ "$_v" = "1" ] && echo "1" || echo "0"
}

trace_sync() {
  if [ -x /system/bin/fsync ]; then
    /system/bin/fsync "$TRACE_LOG" 2>/dev/null || sync
  else
    sync
  fi
}

trace_log() {
  [ "$(read_trace_flag)" = "1" ] || return 0
  _tmsg="$1"
  _tsync="${2:-}"
  if [ -f "$TRACE_LOG" ]; then
    _tsz=$(wc -c < "$TRACE_LOG" 2>/dev/null | tr -d ' ')
    if [ -n "$_tsz" ] && [ "$_tsz" -gt 262144 ] 2>/dev/null; then
      mv -f "$TRACE_LOG" "$TRACE_PREV" 2>/dev/null || true
    fi
  fi
  _tbid=$(cut -c1-8 /proc/sys/kernel/random/boot_id 2>/dev/null)
  printf '[%s] [boot=%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "${_tbid:-?}" "$_tmsg" >> "$TRACE_LOG" 2>/dev/null || true
  chmod 0600 "$TRACE_LOG" 2>/dev/null || true
  [ "$_tsync" = "sync" ] && trace_sync
}

print_crash_banner() {
  _cur_bid=$(cut -c1-8 /proc/sys/kernel/random/boot_id 2>/dev/null)
  if [ -s "$TRACE_LOG" ] && [ -n "$_cur_bid" ]; then
    _last_line=$(tail -n 1 "$TRACE_LOG" 2>/dev/null)
    _last_bid=$(printf '%s\n' "$_last_line" | sed -n 's/.*\[boot=\([^]]*\)\].*/\1/p')
    if [ -n "$_last_bid" ] && [ "$_last_bid" != "$_cur_bid" ] && printf '%s\n' "$_last_line" | grep -q '\[START\]'; then
      echo "[!] 检测到上次会话跨硬重启中断 (last_boot=$_last_bid, cur_boot=$_cur_bid)，最后断点："
      echo "    $_last_line"
      echo ""
    fi
  fi
}

escape_cgroup() {
  _pid="${1:-$$}"
  if [ -w /sys/fs/cgroup/cgroup.procs ]; then
    printf '%s\n' "$_pid" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
  fi
  if grep -Eq 'uid_[1-9][0-9]*' "/proc/$_pid/cgroup" 2>/dev/null; then
    [ -w /sys/fs/cgroup/uid_0/cgroup.procs ] && printf '%s\n' "$_pid" > /sys/fs/cgroup/uid_0/cgroup.procs 2>/dev/null || true
  fi
  for _cgf in /acct/cgroup.procs /acct/uid_0/tasks /dev/cpuset/cgroup.procs /dev/memcg/cgroup.procs /dev/blkio/cgroup.procs /dev/stune/cgroup.procs; do
    [ -w "$_cgf" ] && printf '%s\n' "$_pid" > "$_cgf" 2>/dev/null || true
  done
}

get_tracer() { awk '/^TracerPid:/{print $2}' /proc/1/status 2>/dev/null; }

get_pid1_bridge() {
  c=$(grep -c 'sys_bridge' /proc/1/maps 2>/dev/null || true)
  [ -z "$c" ] && c=0
  echo "$c"
}

find_procs_by_exe() {
  _name="$1"
  _want_ppid="${2:-}"
  _pids=$(ls -l /proc/[0-9]*/exe 2>/dev/null | awk -v n="$_name" -v self="$$" '
    {
      tgt = ""
      for (i = 1; i <= NF; i++) {
        if ($i == "->") {
          tgt = $(i + 1)
          break
        }
      }
      if (tgt ~ ("/" n "$")) {
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^\/proc\/[0-9]+\/exe$/) {
            p = $i
            sub(/^\/proc\//, "", p)
            sub(/\/exe$/, "", p)
            if (p != self) print p
            break
          }
        }
      }
    }')
  for _p in $_pids; do
    if [ -n "$_want_ppid" ]; then
      _pp=$(awk '/^PPid:/{print $2}' "/proc/$_p/status" 2>/dev/null)
      [ "$_pp" = "$_want_ppid" ] || continue
    fi
    printf '%s\n' "$_p"
  done
}

get_nya_pids() {
  M=$(find_procs_by_exe zygiskd64 1 | head -n 1)
  D=""
  [ -n "$M" ] && D=$(find_procs_by_exe zygiskd64 "$M" | head -n 1)
  echo "$M $D"
}

get_pid1_zygote64() {
  for _zp in $(pidof zygote64 2>/dev/null); do
    _zpp=$(awk '/^PPid:/{print $2}' "/proc/$_zp/status" 2>/dev/null)
    if [ "$_zpp" = "1" ]; then
      printf '%s\n' "$_zp"
      return 0
    fi
  done
  pidof zygote64 2>/dev/null | awk '{print $1}'
}

check_context_state() {
  _ctx="$1"
  _err=$( (printf '%s' "$_ctx" > /sys/fs/selinux/context) 2>&1 ) && { echo "ok"; return 0; }
  case "$_err" in
    *"Invalid argument"*|*"invalid"*) echo "invalid" ;;
    *) echo "denied" ;;
  esac
}

can_run_in_core() {
  [ -x /system/bin/runcon ] || return 1
  _cr_cur=$(/system/bin/runcon u:r:rs_core:s0 /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null' 2>/dev/null | tr -d '\000\015\n')
  [ "$_cr_cur" = "u:r:rs_core:s0" ]
}

can_dyn_in_core() {
  _cd_cur=$( (print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current 2>/dev/null || exit 1; exec /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null') 2>/dev/null | tr -d '\000\015\n' )
  [ "$_cd_cur" = "u:r:rs_core:s0" ]
}

can_enter_core() {
  can_run_in_core || can_dyn_in_core
}

probe_rs_core_transition() {
  _PROBED_RS_CORE=1
  _ae_pre=$(cat /proc/self/attr/exec 2>&1 | tr '\000\r\n\t' '    ' | cut -c1-80)
  _ap_pre=$(cat /proc/self/attr/prev 2>&1 | tr '\000\r\n\t' '    ' | cut -c1-80)
  _we=$( ( { print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/exec; } 2>&1; _r=$?; _x=""; read -r _x < /proc/self/attr/exec 2>/dev/null || true; echo "w=$_r rd=[$_x]" ) | tr '\000\r\n\t' '    ' | cut -c1-120 )
  _wc=$( ( { print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current; } 2>&1; _r=$?; _x=""; read -r _x < /proc/self/attr/current 2>/dev/null || true; echo "w=$_r rd=[$_x]" ) | tr '\000\r\n\t' '    ' | cut -c1-120 )
  _de=$( ( { print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current; } 2>&1; _r=$?; echo "w=$_r"; exec /system/bin/sh -c 'cat /proc/self/attr/current; echo "|"; cat /proc/self/attr/exec' 2>&1 ) | tr '\000\r\n\t' '    ' | cut -c1-140 )
  _dce=$( ( { print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current; } 2>&1; _r1=$?; { print -rn -- '' > /proc/self/attr/exec; } 2>&1; _r2=$?; echo "w1=$_r1 w2=$_r2"; exec /system/bin/sh -c 'cat /proc/self/attr/current; echo "|"; cat /proc/self/attr/exec' 2>&1 ) | tr '\000\r\n\t' '    ' | cut -c1-140 )
  _rc_cmd=$(/system/bin/runcon u:r:rs_core:s0 /system/bin/sh -c 'cat /proc/self/attr/current; echo "|"; cat /proc/self/attr/exec' 2>&1 | tr '\000\r\n\t' '    ' | cut -c1-120)
  _rc_rc=$?
  trace_log "[PROBE] pre exec=[${_ae_pre}] prev=[${_ap_pre}]" sync
  trace_log "[PROBE] w_exec_bi=${_we} | w_cur_bi=${_wc}" sync
  trace_log "[PROBE] dyn_exec_bi=${_de}" sync
  trace_log "[PROBE] dyn_clrexec_bi=${_dce}" sync
  trace_log "[PROBE] runcon_full rc=$_rc_rc out=[${_rc_cmd}]" sync
  _avc=$(dmesg 2>/dev/null | grep -E 'avc:.*rs_core' | tail -n 3 | tr '\r\n\t' '   ' | cut -c1-240)
  [ -n "$_avc" ] && trace_log "[PROBE] avc_rs_core=$_avc" sync
}

check_rs_core_domain() {
  _st=$(check_context_state 'u:r:rs_core:s0')
  if [ "$_st" = "ok" ]; then
    echo 1
  elif [ "$_st" = "denied" ] && can_enter_core; then
    echo 1
  else
    echo 0
  fi
}

check_zygisk_file_type() {
  _st1=$(check_context_state 'u:object_r:zygisk_file:s0')
  _st2=$(check_context_state 'u:r:rs_core:s0')
  if [ "$_st1" = "ok" ] && [ "$_st2" = "ok" ]; then
    echo 1
  elif [ "$_st1" = "denied" ] && [ "$_st2" = "denied" ] && can_enter_core; then
    echo 1
  else
    echo 0
  fi
}

run_in_core() {
  if can_run_in_core; then
    /system/bin/runcon u:r:rs_core:s0 "$@"
  elif can_dyn_in_core; then
    (print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current 2>/dev/null && exec "$@")
  else
    "$@"
  fi
}

run_mod_sh() {
  if [ -x "$PAYLOAD/bin/busybox" ]; then
    ASH_STANDALONE=0 run_in_core "$PAYLOAD/bin/busybox" sh "$@"
  else
    run_in_core /system/bin/sh "$@"
  fi
}

valid_mod_id() {
  case "$1" in ""|.|..|rezygisk|zygisksu|*/*) return 1 ;; esac
  printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9._-]+$'
}

clean_val() { printf '%s' "$1" | tr '\t\r\n' '   '; }

get_cpu_abis() {
  P1=$(getprop ro.system.product.cpu.abilist)
  P2=$(getprop ro.product.abilist)
  if [ "${#P2}" -gt "${#P1}" ]; then printf '%s' "$P2"; else printf '%s' "$P1"; fi
}

atomic_cp() {
  src="$1"; dst="$2"; mode="$3"; ctx="$4"
  tmp="${dst}.rs_new"
  rm -f "$tmp"
  cp -f "$src" "$tmp" || return 1
  chown 0:0 "$tmp" 2>/dev/null || true
  chmod "$mode" "$tmp" || { rm -f "$tmp"; return 1; }
  [ -n "$ctx" ] && chcon "$ctx" "$tmp" 2>/dev/null || true
  mv -f "$tmp" "$dst" || { rm -f "$tmp"; return 1; }
  return 0
}

atomic_cp_if_changed() {
  src="$1"; dst="$2"; mode="$3"; ctx="$4"
  if [ -f "$dst" ] && cmp -s "$src" "$dst" 2>/dev/null; then
    return 0
  fi
  atomic_cp "$src" "$dst" "$mode" "$ctx"
}

stat_meta() {
  _sp="$1"
  if [ -x "$PAYLOAD/bin/busybox" ]; then
    "$PAYLOAD/bin/busybox" stat -c '%d:%i:%u:%g:%X:%Y:%Z' "$_sp" 2>/dev/null && return 0
  fi
  /system/bin/stat -c '%d:%i:%u:%g:%X:%Y:%Z' "$_sp" 2>/dev/null
}

install_shims() {
  mkdir -p "$PAYLOAD/shims"
  cat > "$PAYLOAD/shims/unshare" <<'USHIM'
#!/system/bin/sh
ARGS=""; NEED_SLAVE=0; HAVE_M=0
while [ $# -gt 0 ]; do
  case "$1" in
    --propagation)
      shift
      if [ $# -gt 0 ]; then
        case "$1" in slave|rslave) NEED_SLAVE=1 ;; esac
        shift
      fi
      ;;
    --propagation=*)
      case "${1#--propagation=}" in slave|rslave) NEED_SLAVE=1 ;; esac
      shift
      ;;
    -m) HAVE_M=1; ARGS="$ARGS -m"; shift ;;
    --) shift; break ;;
    *) break ;;
  esac
done
if [ "$HAVE_M" = "1" ] && [ "$NEED_SLAVE" = "1" ]; then
  exec /system/bin/unshare $ARGS /system/bin/sh -c 'mount --make-rslave / 2>/dev/null || true; exec "$@"' _ "$@"
else
  exec /system/bin/unshare $ARGS "$@"
fi
USHIM
  chmod 0755 "$PAYLOAD/shims/unshare"
  if [ -x "$PAYLOAD/bin/resetprop" ]; then
    printf '#!/system/bin/sh\nREAL_RP="%s/bin/resetprop"\n' "$PAYLOAD" > "$PAYLOAD/shims/resetprop"
    cat >> "$PAYLOAD/shims/resetprop" <<'RPSHIM'
[ -x "$REAL_RP" ] || exit 127

[ "${1:-}" = "resetprop" ] && shift

# 显式查询 / 高级控制命令直接透传
case "${1:-}" in
  ""|-h|--help|-P|--seals|--seal|-sl|--seal-arena|-sla|--unseal|--unseal-arena|--compact|--nuke|-nk|--hexpatch-delete|--observe-init|--dir)
    exec "$REAL_RP" "$@"
    ;;
  -w|--wait)
    _name="${2:-}"
    [ -n "$_name" ] || exit 1
    if [ $# -ge 3 ]; then
      _old="$3"
      _i=0
      while [ "$_i" -lt 300 ]; do
        _cur=$(/system/bin/getprop "$_name" 2>/dev/null)
        if [ -n "$_cur" ] && [ "$_cur" != "$_old" ]; then
          exit 0
        fi
        sleep 0.2
        _i=$((_i + 1))
      done
      exit 1
    else
      _i=0
      while [ "$_i" -lt 300 ]; do
        _cur=$(/system/bin/getprop "$_name" 2>/dev/null)
        [ -n "$_cur" ] && exit 0
        sleep 0.2
        _i=$((_i + 1))
      done
      exit 1
    fi
    ;;
esac

stealth_set() {
  _sk="$1"
  _sv="$2"
  _sp="$3"
  if [ "$_sp" = "1" ]; then
    "$REAL_RP" --stealth -p "$_sk" "$_sv" && return 0
    "$REAL_RP" -p "$_sk" "$_sv"
  else
    case "$_sk" in
      ro.*)
        "$REAL_RP" --stealth "$_sk" "$_sv" && return 0
        "$REAL_RP" -n "$_sk" "$_sv"
        ;;
      *)
        "$REAL_RP" -n "$_sk" "$_sv" && return 0
        "$REAL_RP" --stealth "$_sk" "$_sv"
        ;;
    esac
  fi
}
stealth_del() {
  _dk="$1"
  _dp="$2"
  [ -n "$_dk" ] || return 1
  "$REAL_RP" "$_dk" >/dev/null 2>&1 || return 0
  if [ "$_dp" = "1" ]; then
    "$REAL_RP" -p --nuke "$_dk" >/dev/null 2>&1 && return 0
    "$REAL_RP" --hexpatch-delete "$_dk" >/dev/null 2>&1 && return 0
    "$REAL_RP" -p --delete "$_dk" && "$REAL_RP" --compact
  else
    "$REAL_RP" --nuke "$_dk" >/dev/null 2>&1 && return 0
    "$REAL_RP" --hexpatch-delete "$_dk" >/dev/null 2>&1 && return 0
    "$REAL_RP" --delete "$_dk" && "$REAL_RP" --compact
  fi
}

_persist=0
_del=0
_if_diff=0
_has_match=0
_match_needle=""
_file_arg=""
_end_opts=0
_pos_cnt=0
_p1=""
_p2=""

while [ $# -gt 0 ]; do
  _a="$1"
  if [ "$_end_opts" = "0" ]; then
    case "$_a" in
      --) _end_opts=1; shift; continue ;;
      -n|-v|--quiet|--skip-svc|--skip-persist|--stealth|-st|--init) shift; continue ;;
      -p) _persist=1; shift; continue ;;
      -d|--delete|--delete-if-exist) _del=1; shift; continue ;;
      --if-diff) _if_diff=1; shift; continue ;;
      --if-match)
        _has_match=1
        shift
        _match_needle="${1:-}"
        [ $# -gt 0 ] && shift
        continue
        ;;
      -f)
        shift
        _file_arg="${1:-}"
        [ $# -gt 0 ] && shift
        continue
        ;;
      -P|--dir|--timeout|--duration|--seal|-sl|--seal-arena|-sla|--unseal|--unseal-arena|--nuke|-nk|--hexpatch-delete)
        exec "$REAL_RP" "$@"
        ;;
    esac
  fi
  if [ "$_pos_cnt" = "0" ]; then
    _p1="$_a"
    _pos_cnt=1
  elif [ "$_pos_cnt" = "1" ]; then
    _p2="$_a"
    _pos_cnt=2
  else
    # 超出 2 个位置参数，原样交给 REAL_RP
    exec "$REAL_RP" "$_p1" "$_p2" "$@"
  fi
  shift
done

if [ -n "$_file_arg" ]; then
  [ -r "$_file_arg" ] || exit 1
  while IFS= read -r _fl || [ -n "$_fl" ]; do
    _fl=$(printf '%s' "$_fl" | tr -d '\r' | sed 's/^[[:space:]]*//')
    case "$_fl" in ""|\#*) continue ;; *=*) ;; *) continue ;; esac
    _fk=$(printf '%s' "${_fl%%=*}" | sed 's/[[:space:]]*$//')
    _fv=$(printf '%s' "${_fl#*=}" | sed 's/^[[:space:]]*//')
    [ -n "$_fk" ] && stealth_set "$_fk" "$_fv" "$_persist" || true
  done < "$_file_arg"
  exit 0
fi

if [ "$_del" = "1" ] && [ "$_pos_cnt" = "1" ]; then
  stealth_del "$_p1" "$_persist"
  exit $?
fi

if [ "$_pos_cnt" = "2" ]; then
  if [ "$_if_diff" = "1" ]; then
    _cur=$("$REAL_RP" "$_p1" 2>/dev/null)
    if [ -n "$_cur" ] && [ "$_cur" != "$_p2" ]; then
      stealth_set "$_p1" "$_p2" "$_persist"
      exit $?
    fi
    exit 0
  fi
  if [ "$_has_match" = "1" ]; then
    _cur=$("$REAL_RP" "$_p1" 2>/dev/null)
    if [ "$_cur" = "$_match_needle" ]; then
      stealth_set "$_p1" "$_p2" "$_persist"
      exit $?
    fi
    exit 0
  fi
  stealth_set "$_p1" "$_p2" "$_persist"
  exit $?
fi

if [ "$_pos_cnt" = "1" ]; then
  if [ "$_persist" = "1" ]; then
    exec "$REAL_RP" -p "$_p1"
  fi
  exec "$REAL_RP" "$_p1"
fi

exec "$REAL_RP"
RPSHIM
    chmod 0755 "$PAYLOAD/shims/resetprop"
  fi
  rm -f "$PAYLOAD/shims/unzip" "$PAYLOAD/shims/getevent"
  printf '#!/system/bin/sh\nDUMMY_ZIP="%s/dummy.zip"\nBB_BIN="%s/bin/busybox"\n' "$PAYLOAD" "$PAYLOAD" > "$PAYLOAD/shims/unzip"
  cat >> "$PAYLOAD/shims/unzip" <<'UZSHIM'
parse_unzip_args() {
  j=0; dest="."; pipe=0; list_only=0; in_excl=0; got_zip=0; zip_arg=""
  pats=""; excls=""
  while [ $# -gt 0 ]; do
    case "$1" in
      -d) in_excl=0; shift; dest="${1:-.}";;
      -d?*) in_excl=0; dest="${1#-d}";;
      -x) in_excl=1;;
      -p) in_excl=0; pipe=1;;
      -l) in_excl=0; list_only=1;;
      -*) in_excl=0
          case "$1" in *j*) j=1;; esac
          case "$1" in *p*) pipe=1;; esac
          case "$1" in *l*) list_only=1;; esac ;;
      *)
        if [ "$in_excl" = "1" ]; then
          excls="${excls:+$excls|}${1#./}"
        elif [ "$got_zip" = "0" ]; then
          got_zip=1
          zip_arg="$1"
        else
          pats="${pats:+$pats|}${1#./}"
        fi ;;
    esac
    shift
  done
}
parse_unzip_args "$@"
if [ -z "${UNPACK_DIR:-}" ] || [ ! -d "$UNPACK_DIR" ] || { [ -n "$zip_arg" ] && [ "$zip_arg" != "$DUMMY_ZIP" ] && [ -f "$zip_arg" ]; }; then
  if [ -x /system/bin/unzip ]; then
    exec /system/bin/unzip "$@"
  elif [ -x "$BB_BIN" ]; then
    exec "$BB_BIN" unzip "$@"
  fi
  exit 127
fi
if [ "$list_only" = "1" ]; then
  (cd "$UNPACK_DIR" || exit 1; find . \( -type f -o -type l \) | sed 's|^\./||')
  exit 0
fi
[ "$pipe" = "1" ] || mkdir -p "$dest" 2>/dev/null || true
dest=$(/system/bin/readlink -f "$dest" 2>/dev/null || printf '%s' "$dest")
set -f
(
  cd "$UNPACK_DIR" || exit 1
  find . \( -type f -o -type l \) 2>/dev/null | sed 's|^\./||' | while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    keep=0
    if [ -z "$pats" ]; then
      keep=1
    else
      OLD_IFS="$IFS"; IFS='|'
      for pat in $pats; do
        [ -n "$pat" ] || continue
        case "$pat" in */) pat="${pat}*" ;; esac
        case "$rel" in $pat) keep=1; break ;; esac
      done
      IFS="$OLD_IFS"
    fi
    [ "$keep" = "1" ] || continue
    if [ -n "$excls" ]; then
      OLD_IFS="$IFS"; IFS='|'
      for ep in $excls; do
        [ -n "$ep" ] || continue
        case "$ep" in */) ep="${ep}*" ;; esac
        case "$rel" in $ep) keep=0; break ;; esac
      done
      IFS="$OLD_IFS"
    fi
    [ "$keep" = "1" ] || continue
    if [ "$pipe" = "1" ]; then
      cat "$rel"
    elif [ "$j" = "1" ]; then
      mkdir -p "$dest"
      cp -af "$rel" "$dest/$(basename "$rel")"
    else
      mkdir -p "$dest/$(dirname "$rel")"
      cp -af "$rel" "$dest/$rel"
    fi
  done
)
set +f
exit 0
UZSHIM
  chmod 0755 "$PAYLOAD/shims/unzip"
  rm -f "$PAYLOAD/shims/su"
  [ -x "$PAYLOAD/bin/rs_su" ] && ln -sf "$PAYLOAD/bin/rs_su" "$PAYLOAD/shims/su"
  rm -f "$PAYLOAD/shims/busybox"
  if [ -x "$PAYLOAD/bin/busybox" ]; then
    printf '#!/system/bin/sh\nREAL_BB="%s/bin/busybox"\n' "$PAYLOAD" > "$PAYLOAD/shims/busybox"
    cat >> "$PAYLOAD/shims/busybox" <<'BBSHIM'
case "${1:-}" in
  chcon)
    shift
    _ref=""; _opts=""
    _n=$#; _i=0
    while [ "$_i" -lt "$_n" ]; do
      _a="$1"; shift
      case "$_a" in
        --reference=*) _ref="${_a#--reference=}" ;;
        --reference) _ref="${1:-}"; [ $# -gt 0 ] && { shift; _i=$((_i + 1)); } ;;
        -h|-R|-f|-v|-hR|-Rh) _opts="$_opts $_a" ;;
        *) set -- "$@" "$_a" ;;
      esac
      _i=$((_i + 1))
    done
    if [ -n "$_ref" ]; then
      _ctx=$(/system/bin/stat -c '%C' "$_ref" 2>/dev/null)
      [ -n "$_ctx" ] || _ctx=$(/system/bin/ls -dZ "$_ref" 2>/dev/null | awk '{print $1}')
      [ -n "$_ctx" ] && [ "$_ctx" != "?" ] || exit 1
      exec /system/bin/chcon $_opts "$_ctx" "$@"
    fi
    exec /system/bin/chcon $_opts "$@"
    ;;
  chown) shift; exec /system/bin/chown "$@" ;;
  *) exec "$REAL_BB" "$@" ;;
esac
BBSHIM
    chmod 0755 "$PAYLOAD/shims/busybox"
  fi
  if [ -x "$PAYLOAD/bin/busybox" ]; then
    for app in $("$PAYLOAD/bin/busybox" --list 2>/dev/null); do
      case "$app" in sh|ash|unshare|resetprop|su|mount|umount|chcon|runcon|setprop|getprop|unzip|getevent) continue ;; esac
      [ -e "$PAYLOAD/shims/$app" ] || ln -sf "$PAYLOAD/bin/busybox" "$PAYLOAD/shims/$app"
    done
  fi
  rm -rf /data/adb/.rs_bin 2>/dev/null || true
  mkdir -p "$RS_BIN_DIR" 2>/dev/null || true
  chown 0:0 "$RS_BIN_DIR" 2>/dev/null || true
  chmod 0700 "$RS_BIN_DIR" 2>/dev/null || true
  chcon u:object_r:adb_data_file:s0 "$RS_BIN_DIR" 2>/dev/null || true
  [ -x "$PAYLOAD/bin/rs_su" ] && atomic_cp "$PAYLOAD/bin/rs_su" "$RS_BIN_DIR/su" 0755 u:object_r:system_file:s0 || true
  [ -f "$PAYLOAD/shims/resetprop" ] && atomic_cp "$PAYLOAD/shims/resetprop" "$RS_BIN_DIR/resetprop" 0755 u:object_r:system_file:s0 || true
  [ -x "$PAYLOAD/bin/busybox" ] && atomic_cp "$PAYLOAD/bin/busybox" "$RS_BIN_DIR/busybox" 0755 u:object_r:system_file:s0 || true
}

write_core_mode_config() {
  want_mode="$1"
  mkdir -p "$WORKDIR"
  chown 0:1000 "$WORKDIR" 2>/dev/null || true
  chmod 0710 "$WORKDIR" 2>/dev/null || true
  chcon u:object_r:system_file:s0 "$WORKDIR" 2>/dev/null || true
  if [ "$want_mode" = "ptrace" ]; then printf 'init_agent=0\n' > "$WORKDIR/config.prop.rs_new"
  else printf 'init_agent=1\n' > "$WORKDIR/config.prop.rs_new"; fi
  chown 0:0 "$WORKDIR/config.prop.rs_new" 2>/dev/null || true
  chmod 0600 "$WORKDIR/config.prop.rs_new" 2>/dev/null || true
  chcon u:object_r:system_file:s0 "$WORKDIR/config.prop.rs_new" 2>/dev/null || true
  mv -f "$WORKDIR/config.prop.rs_new" "$WORKDIR/config.prop"
}

sync_bridge_files() {
  want_mode="$1"
  case "$(get_cpu_abis)" in
    *armeabi-v7a*)
      if [ ! -f "$PAYLOAD/nyazygisk/lib/libzygisk.so" ]; then
        rm -rf "$MODDIR/lib" "$MODDIR/bin/zygiskd32" "$MODDIR/bin/zygisk-ptrace32" "$WORKDIR/lib"
      fi
      ;;
    *)
      rm -rf "$MODDIR/lib" "$MODDIR/bin/zygiskd32" "$MODDIR/bin/zygisk-ptrace32" "$WORKDIR/lib"
      ;;
  esac
  _b_mapped=$(get_pid1_bridge)
  if [ "$want_mode" = "ptrace" ]; then
    rm -f "$MODDIR/lib64/libsys_bridge.so"
    [ "$_b_mapped" -le 0 ] 2>/dev/null && rm -f "$WORKDIR/lib64/libsys_bridge.so"
  else
    [ -f "$PAYLOAD/nyazygisk/lib64/libsys_bridge.so" ] && \
      atomic_cp_if_changed "$PAYLOAD/nyazygisk/lib64/libsys_bridge.so" "$MODDIR/lib64/libsys_bridge.so" 0644 u:object_r:system_lib_file:s0
  fi
}

flatten_sepolicy() {
  out="$1"; out_tmp="${out}.tmp"; : > "$out_tmp"; set +f
  for d in "$MODROOT"/*; do
    [ -d "$d" ] || continue
    id=$(basename "$d")
    case "$id" in .*|rezygisk|zygisksu) continue ;; esac
    [ -f "$d/disable" ] && continue
    [ -f "$d/sepolicy.rule" ] || continue
    while IFS= read -r line || [ -n "$line" ]; do
      line="${line%%#*}"
      line=$(printf '%s' "$line" | tr -d '\r;')
      [ -z "$line" ] && continue
      case "$line" in *"~"*) continue ;; esac
      spaced=$(printf '%s' "$line" | sed 's/{/ { /g; s/}/ } /g; s/,/ /g')
      set -f; set -- $spaced; op="${1:-}"
      case "$op" in
        type)
          shift; tname="${1:-}"; [ -n "$tname" ] && shift || { set +f; continue; }
          attrs=""
          for tok in "$@"; do
            case "$tok" in "{"|"}") continue ;; *) attrs="$attrs $tok" ;; esac
          done
          set -- $attrs
          if [ $# -eq 0 ]; then
            printf 'type %s\n' "$tname" >> "$out_tmp"
          else
            a1="$1"; a2="${2:-}"
            [ -n "$a2" ] && printf 'type %s %s %s\n' "$tname" "$a1" "$a2" >> "$out_tmp" || printf 'type %s %s\n' "$tname" "$a1" >> "$out_tmp"
            shift; [ -n "$a2" ] && shift
            for extra_a in "$@"; do printf 'typeattribute %s %s\n' "$tname" "$extra_a" >> "$out_tmp"; done
          fi ;;
        typeattribute|attradd)
          shift; slot=0; in_brace=0; s_t=""; s_a=""
          for tok in "$@"; do
            [ "$tok" = "{" ] && { in_brace=1; continue; }
            [ "$tok" = "}" ] && { in_brace=0; slot=$((slot + 1)); continue; }
            [ "$slot" = "0" ] && s_t="$s_t $tok"; [ "$slot" = "1" ] && s_a="$s_a $tok"
            [ "$in_brace" = "0" ] && slot=$((slot + 1))
          done
          for tt in $s_t; do for aa in $s_a; do printf 'typeattribute %s %s\n' "$tt" "$aa" >> "$out_tmp"; done; done ;;
        permissive)
          shift
          for tok in "$@"; do
            case "$tok" in "{"|"}") continue ;; *) printf 'permissive %s\n' "$tok" >> "$out_tmp" ;; esac
          done ;;
        allow|auditallow|dontaudit)
          _av_op="$op"
          shift
          allow_line=$(printf '%s' "$*" | sed 's/:/ /g')
          set -- $allow_line
          slot=0; in_brace=0; s_src=""; s_tgt=""; s_cls=""; s_perm=""
          for tok in "$@"; do
            [ "$tok" = "{" ] && { in_brace=1; continue; }
            [ "$tok" = "}" ] && { in_brace=0; slot=$((slot + 1)); continue; }
            case "$slot" in 0) s_src="$s_src $tok";; 1) s_tgt="$s_tgt $tok";; 2) s_cls="$s_cls $tok";; 3) s_perm="$s_perm $tok";; esac
            [ "$in_brace" = "0" ] && slot=$((slot + 1))
          done
          if [ -n "$s_src" ] && [ -n "$s_tgt" ] && [ -n "$s_cls" ] && [ -n "$s_perm" ]; then
            for a in $s_src; do for b in $s_tgt; do for c in $s_cls; do for pm in $s_perm; do
              [ "$a" = "*" ] && a="domain"; [ "$b" = "*" ] && b="domain"
              printf '%s %s %s %s %s\n' "$_av_op" "$a" "$b" "$c" "$pm" >> "$out_tmp"
            done; done; done; done
          fi ;;
        type_transition)
          shift
          tt_line=$(printf '%s' "$*" | sed 's/:/ /g')
          set -- $tt_line
          slot=0; in_brace=0; s_src=""; s_tgt=""; s_cls=""; s_new=""
          for tok in "$@"; do
            [ "$tok" = "{" ] && { in_brace=1; continue; }
            [ "$tok" = "}" ] && { in_brace=0; slot=$((slot + 1)); continue; }
            case "$slot" in 0) s_src="$s_src $tok";; 1) s_tgt="$s_tgt $tok";; 2) s_cls="$s_cls $tok";; 3) s_new="$s_new $tok";; esac
            [ "$in_brace" = "0" ] && slot=$((slot + 1))
          done
          if [ "$slot" -eq 4 ] && [ -n "$s_src" ] && [ -n "$s_tgt" ] && [ -n "$s_cls" ] && [ -n "$s_new" ]; then
            for a in $s_src; do for b in $s_tgt; do for c in $s_cls; do for nt in $s_new; do
              printf 'type_transition %s %s %s %s\n' "$a" "$b" "$c" "$nt" >> "$out_tmp"
            done; done; done; done
          fi ;;
      esac
      set +f
    done < "$d/sepolicy.rule"
  done
  set +f
  if command -v awk >/dev/null 2>&1; then
    awk '!seen[$0]++' "$out_tmp" > "$out" && rm -f "$out_tmp" || mv -f "$out_tmp" "$out"
  else
    mv -f "$out_tmp" "$out"
  fi
}

find_xp_mod_dirs() {
  for _xd in "$MODROOT"/*; do
    [ -d "$_xd" ] || continue
    _xid=$(basename "$_xd")
    case "$_xid" in .*|rezygisk|zygisksu) continue ;; esac
    [ -f "$_xd/disable" ] && continue
    if [ -f "$_xd/bin/dex2oat32" ] || [ -f "$_xd/bin/dex2oat64" ]; then
      printf '%s\n' "$_xd"
    fi
  done
}

apply_sepolicy_if_needed() {
  if [ "$(read_skip_sepolicy_flag)" = "1" ]; then
    trace_log "[INFO] skip_sepolicy=1: skipping rz_sepolicy.ko" sync
    echo "WARN: 已开启不加载 rz_sepolicy.ko（实验性），跳过 SELinux 策略注入" >&2
    return 0
  fi
  RULES_FILE="$PAYLOAD/extra.rules"
  HASH_FILE="$PAYLOAD/.rules_hash"
  flatten_sepolicy "$RULES_FILE"
  KO_HASH=$(md5sum "$PAYLOAD/ko/rz_sepolicy.ko" 2>/dev/null | awk '{print $1}')
  RULES_HASH=$(md5sum "$RULES_FILE" 2>/dev/null | awk '{print $1}')
  CUR_HASH="${KO_HASH}_${RULES_HASH}"
  OLD_HASH=$(cat "$HASH_FILE" 2>/dev/null || echo "")
  ZF_OK=$(check_zygisk_file_type)

  if [ "$ZF_OK" != "1" ] || [ "$CUR_HASH" != "$OLD_HASH" ]; then
    [ -f "$PAYLOAD/ko/rz_sepolicy.ko" ] || { echo "ERR: 缺少 rz_sepolicy.ko"; return 1; }
    if lsmod 2>/dev/null | grep -q '^rz_sepolicy '; then
      rmmod rz_sepolicy 2>/dev/null || true
    fi
    _cur_bid=$(cut -c1-8 /proc/sys/kernel/random/boot_id 2>/dev/null)
    _old_bid=$(cat "$SE_DELTA_BOOT" 2>/dev/null || echo "")
    if [ -n "$_cur_bid" ] && [ "$_cur_bid" != "$_old_bid" ]; then
      rm -f "$SE_DELTA" "$SE_DELTA_NEW"
      printf '%s' "$_cur_bid" > "$SE_DELTA_BOOT"
    fi
    rm -f "$SE_DELTA_NEW"
    _er_lines=$(wc -l < "$RULES_FILE" 2>/dev/null | tr -d ' ')
    trace_log "[START] insmod rz_sepolicy.ko extra_lines=${_er_lines:-0}" sync
    if ! insmod "$PAYLOAD/ko/rz_sepolicy.ko" "rules_file=$RULES_FILE" "delta_file=$SE_DELTA_NEW" 2>&1; then
      trace_log "[ERR] insmod rz_sepolicy.ko failed" sync
      echo "ERR: insmod rz_sepolicy.ko 失败"; return 2
    fi
    _st_zf=$(check_context_state 'u:object_r:zygisk_file:s0')
    _st_rc=$(check_context_state 'u:r:rs_core:s0')
    if [ "$_st_zf" = "invalid" ] || [ "$_st_rc" = "invalid" ]; then
      trace_log "[ERR] rz_sepolicy ineffective (zf=$_st_zf rc=$_st_rc)" sync
      echo "ERR: .ko 加载后策略未生效 (zf=$_st_zf rc=$_st_rc)"; return 3
    fi
    if [ -s "$SE_DELTA_NEW" ]; then
      chmod 0600 "$SE_DELTA_NEW" 2>/dev/null || true
      if [ "$(head -n 1 "$SE_DELTA_NEW" 2>/dev/null)" = "# fresh=1" ]; then
        mv -f "$SE_DELTA_NEW" "$SE_DELTA"
      else
        [ -f "$SE_DELTA" ] || printf '# fresh=0\n' > "$SE_DELTA"
        grep -v '^#' "$SE_DELTA_NEW" >> "$SE_DELTA" 2>/dev/null || true
        rm -f "$SE_DELTA_NEW"
      fi
      chmod 0600 "$SE_DELTA" 2>/dev/null || true
    fi
    trace_log "[OK] rz_sepolicy applied (zf=$_st_zf rc=$_st_rc), starting rmmod" sync
    rmmod rz_sepolicy 2>/dev/null || true
    trace_log "[OK] rmmod rz_sepolicy done" sync
    _nnp=$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null)
    _sec=$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null)
    _cap=$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null)
    _rce="no_runcon"; _rco=""
    if [ -x /system/bin/runcon ]; then
      _rco=$(/system/bin/runcon u:r:rs_core:s0 /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null || id 2>/dev/null' 2>&1)
      _rce=$?
    fi
    _rco=$(printf '%s' "$_rco" | tr '\r\n\t' '   ' | cut -c1-160)
    trace_log "[PROBE] rs_core_exec rc=$_rce nnp=${_nnp:-?} sec=${_sec:-?} cap=${_cap:-?} out=${_rco}" sync
    _rz_dm=$(dmesg 2>/dev/null | grep -E 'rz_sepolicy: (done|aborted)' | tail -n 1 | cut -c1-200)
    [ -n "$_rz_dm" ] && trace_log "[PROBE] $_rz_dm" sync
    probe_rs_core_transition
    printf '%s' "$CUR_HASH" > "$HASH_FILE"
  fi
  if [ "$(check_context_state "u:object_r:xposed_file:s0")" = "ok" ]; then
    for _xd in "$MODROOT"/*; do
      [ -d "$_xd" ] || continue
      _xid=$(basename "$_xd")
      case "$_xid" in .*|rezygisk|zygisksu) continue ;; esac
      [ -f "$_xd/disable" ] && continue
      if [ -f "$_xd/manager.apk" ] && { [ -f "$_xd/bin/dex2oat32" ] || [ -f "$_xd/bin/dex2oat64" ] || [ -f "$_xd/daemon.apk" ]; }; then
        chcon u:object_r:xposed_file:s0 "$_xd/manager.apk" 2>/dev/null || true
      fi
    done
  fi
  return 0
}

get_path_ctx() {
  _gc_p="$1"
  _gc_c=$(/system/bin/stat -c '%C' "$_gc_p" 2>/dev/null)
  if [ -z "$_gc_c" ] || [ "$_gc_c" = "?" ] || [ "$_gc_c" = "(null)" ]; then
    _gc_c=$(/system/bin/ls -dZ "$_gc_p" 2>/dev/null | awk '{print $1}')
  fi
  case "$_gc_c" in
    u:object_r:*) printf '%s' "$_gc_c"; return 0 ;;
  esac
  return 1
}

resolve_vfs_ctx() {
  _rv_path="$1"; _rv_dir="${2:-0}"
  _rv_canon="$_rv_path"
  case "$_rv_path" in
    /system/vendor/*|/system/product/*|/system/system_ext/*|/system/odm/*)
      _rv_canon="/${_rv_path#/system/}" ;;
  esac
  for _rv_probe in "$_rv_path" "$_rv_canon"; do
    if [ -e "$_rv_probe" ] || [ -L "$_rv_probe" ]; then
      if _rv_c=$(get_path_ctx "$_rv_probe"); then
        printf '%s' "$_rv_c"
        return 0
      fi
    fi
  done
  _rv_cur="$_rv_canon"
  while [ -n "$_rv_cur" ] && [ "$_rv_cur" != "/" ]; do
    _rv_cur=$(dirname "$_rv_cur")
    if [ -d "$_rv_cur" ]; then
      if _rv_c=$(get_path_ctx "$_rv_cur"); then
        case "$_rv_c" in
          u:object_r:rootfs:s0|u:object_r:system_data_file:s0|u:object_r:system_data_root_file:s0) break ;;
          *) printf '%s' "$_rv_c"; return 0 ;;
        esac
      fi
    fi
  done
  if [ "$_rv_dir" = "1" ]; then
    case "$_rv_canon" in
      /vendor/*|/odm/*) printf 'u:object_r:vendor_file:s0' ;;
      *) printf 'u:object_r:system_file:s0' ;;
    esac
    return 0
  fi
  case "$_rv_canon" in
    /vendor/*|/odm/*) printf 'u:object_r:vendor_file:s0' ;;
    *.so) printf 'u:object_r:system_lib_file:s0' ;;
    *) printf 'u:object_r:system_file:s0' ;;
  esac
}

label_module_sysfile() {
  _lm_f="$1"; _lm_rel="$2"
  _lm_ctx=$(resolve_vfs_ctx "$_lm_rel" 0)
  case "$_lm_rel" in
    *.so) chmod 0644 "$_lm_f" 2>/dev/null || true ;;
    */bin/*|*/xbin/*|*.sh) chmod 0755 "$_lm_f" 2>/dev/null || true ;;
    *)
      if [ -x "$_lm_f" ]; then chmod 0755 "$_lm_f" 2>/dev/null || true
      else chmod 0644 "$_lm_f" 2>/dev/null || true; fi ;;
  esac
  chcon -h "$_lm_ctx" "$_lm_f" 2>/dev/null || chcon "$_lm_ctx" "$_lm_f" 2>/dev/null || true
}

emit_vfs_remove_rule() {
  _rp="$1"; _rk="$2"
  while :; do
    case "$_rp" in
      /) break ;;
      */) _rp="${_rp%/}" ;;
      *) break ;;
    esac
  done
  case "$_rp" in ""|/) return 0 ;; esac
  printf '%s\t-\t%s\n' "$_rp" "$_rk" >> "$VFS_RULES"
  case "$_rp" in
    /system/product/*|/system/vendor/*|/system/system_ext/*|/system/odm/*)
      printf '/%s\t-\t%s\n' "${_rp#/system/}" "$_rk" >> "$VFS_RULES" ;;
    /product/*|/vendor/*|/system_ext/*|/odm/*)
      printf '/system%s\t-\t%s\n' "$_rp" "$_rk" >> "$VFS_RULES" ;;
  esac
}

emit_module_remove_rules() {
  _md="$1"
  if [ -f "$_md/.rs_remove" ]; then
    while IFS= read -r _rp || [ -n "$_rp" ]; do
      [ -n "$_rp" ] || continue
      [ -d "$_rp" ] && emit_vfs_remove_rule "$_rp" "remove_dir" || emit_vfs_remove_rule "$_rp" "remove"
    done < "$_md/.rs_remove"
  fi
  if [ -f "$_md/.rs_replace" ]; then
    while IFS= read -r _rp || [ -n "$_rp" ]; do
      [ -n "$_rp" ] || continue
      _has_file=0
      if [ -d "$_md$_rp" ]; then
        _chk=$(find "$_md$_rp" \( -type f -o -type l \) ! -name '.replace' 2>/dev/null | head -n 1)
        [ -n "$_chk" ] && _has_file=1
      fi
      [ "$_has_file" = "1" ] && emit_vfs_remove_rule "$_rp" "replace_dir" || emit_vfs_remove_rule "$_rp" "remove_dir"
    done < "$_md/.rs_replace"
  fi
  for _part in system vendor product system_ext odm; do
    [ -d "$_md/$_part" ] || continue
    find "$_md/$_part" -type f -name '.replace' 2>/dev/null | while IFS= read -r _rf; do
      _rdir=$(dirname "$_rf")
      _rel="${_rdir#$_md}"
      _chk=$(find "$_rdir" \( -type f -o -type l \) ! -name '.replace' 2>/dev/null | head -n 1)
      [ -n "$_chk" ] && emit_vfs_remove_rule "$_rel" "replace_dir" || emit_vfs_remove_rule "$_rel" "remove_dir"
    done
  done
}

cleanup_vfs_stage() {
  if [ -f "$VFS_STAGE_DIR_FILE" ]; then
    _vd=$(cat "$VFS_STAGE_DIR_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
    [ -n "$_vd" ] && rm -rf "/data/$_vd"
    rm -f "$VFS_STAGE_DIR_FILE"
  fi
}

ensure_vfs_stage_root() {
  mkdir -p "$SU_STATE" 2>/dev/null || return 1
  chmod 0700 "$SU_STATE" 2>/dev/null || true
  _vd=$(cat "$VFS_STAGE_DIR_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
  if [ "${#_vd}" -lt 8 ]; then
    _vd=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \r\n')
    [ "${#_vd}" -ge 8 ] || _vd="b8d4f1a27c3e9056"
    printf '%s' "$_vd" > "$VFS_STAGE_DIR_FILE"
    chmod 0600 "$VFS_STAGE_DIR_FILE" 2>/dev/null || true
  fi
  _VFS_STAGE_ROOT="/data/$_vd"
  return 0
}

prep_vfs_stage_parents() {
  _pv_sdir="$1"
  mkdir -p "$_pv_sdir" 2>/dev/null || return 1
  _pv_cur="$_pv_sdir"
  while :; do
    chown 0:0 "$_pv_cur" 2>/dev/null || true
    [ -d "$_pv_cur" ] && chmod 0711 "$_pv_cur" 2>/dev/null || true
    chcon u:object_r:system_file:s0 "$_pv_cur" 2>/dev/null || true
    [ "$_pv_cur" = "$_VFS_STAGE_ROOT" ] && break
    _pv_nxt=$(dirname "$_pv_cur")
    [ "$_pv_nxt" = "$_pv_cur" ] || [ "$_pv_nxt" = "/" ] && break
    _pv_cur="$_pv_nxt"
  done
  return 0
}

is_stock_exists() {
  _is_p="$1"
  _is_al=""
  case "$_is_p" in
    /system/vendor/*|/system/product/*|/system/system_ext/*|/system/odm/*)
      _is_al="/${_is_p#/system/}" ;;
    /vendor/*|/product/*|/system_ext/*|/odm/*)
      _is_al="/system${_is_p}" ;;
  esac
  if [ "${_vfs_was_loaded:-0}" = "1" ] && [ -s "$VFS_PREV_NEW" ]; then
    grep -qxF "$_is_p" "$VFS_PREV_NEW" 2>/dev/null && return 1
    [ -n "$_is_al" ] && grep -qxF "$_is_al" "$VFS_PREV_NEW" 2>/dev/null && return 1
  fi
  [ -e "$_is_p" ] || [ -L "$_is_p" ] && return 0
  [ -n "$_is_al" ] && { [ -e "$_is_al" ] || [ -L "$_is_al" ]; } && return 0
  return 1
}

stage_vfs_file() {
  _sf="$1"; _srel="$2"; _sctx="$3"
  [ -f "$_sf" ] && [ -n "$_srel" ] || return 1
  ensure_vfs_stage_root || return 1
  _sdst="${_VFS_STAGE_ROOT}${_srel}"
  _sdir=$(dirname "$_sdst")
  prep_vfs_stage_parents "$_sdir" || return 1
  _smode="0644"
  case "$_srel" in
    *.so) _smode="0644" ;;
    */bin/*|*/xbin/*|*.sh) _smode="0755" ;;
    *) [ -x "$_sf" ] && _smode="0755" ;;
  esac
  rm -L "$_sdst" 2>/dev/null || true
  atomic_cp_if_changed "$_sf" "$_sdst" "$_smode" "$_sctx" >/dev/null 2>&1 || return 1
  chown 0:0 "$_sdst" 2>/dev/null || true
  chmod "$_smode" "$_sdst" 2>/dev/null || true
  chcon "$_sctx" "$_sdst" 2>/dev/null || true
  printf '%s' "$_sdst"
  return 0
}

stage_vfs_symlink() {
  _sl="$1"; _srel="$2"; _sctx="$3"
  [ -L "$_sl" ] && [ -n "$_srel" ] || return 1
  _slt=$(readlink "$_sl" 2>/dev/null)
  [ -n "$_slt" ] || return 1
  ensure_vfs_stage_root || return 1
  _sdst="${_VFS_STAGE_ROOT}${_srel}"
  _sdir=$(dirname "$_sdst")
  prep_vfs_stage_parents "$_sdir" || return 1
  rm -rf "$_sdst" 2>/dev/null || true
  ln -sf "$_slt" "$_sdst" || return 1
  chown -h 0:0 "$_sdst" 2>/dev/null || true
  chcon -h "$_sctx" "$_sdst" 2>/dev/null || true
  printf '%s' "$_sdst"
  return 0
}

stage_vfs_new_dir() {
  _drel="$1"; _dctx="$2"
  [ -n "$_drel" ] || return 1
  ensure_vfs_stage_root || return 1
  _ddst="${_VFS_STAGE_ROOT}${_drel}"
  _dpdir=$(dirname "$_ddst")
  prep_vfs_stage_parents "$_dpdir" || return 1
  mkdir -p "$_ddst" 2>/dev/null || return 1
  chown 0:0 "$_ddst" 2>/dev/null || true
  chmod 0755 "$_ddst" 2>/dev/null || true
  chcon "$_dctx" "$_ddst" 2>/dev/null || true
  printf '%s' "$_ddst"
  return 0
}

emit_vfs_rule_with_aliases() {
  _er="$1"; _ed="$2"; _ek="${3:-}"; _et="${4:-}"
  if [ -n "$_et" ] && [ -n "$_ek" ]; then
    printf '%s\t%s\t%s\t%s\n' "$_er" "$_ed" "$_ek" "$_et" >> "$VFS_RULES"
  elif [ -n "$_ek" ]; then
    printf '%s\t%s\t%s\n' "$_er" "$_ed" "$_ek" >> "$VFS_RULES"
  else
    printf '%s\t%s\n' "$_er" "$_ed" >> "$VFS_RULES"
  fi
  case "$_ek" in
    new|new_dir|new_symlink) printf '%s\n' "$_er" >> "$VFS_NEW_LIST" ;;
  esac
  case "$_er" in
    /system/product/*|/system/vendor/*|/system/system_ext/*|/system/odm/*)
      _eal="/${_er#/system/}"
      if [ -n "$_et" ] && [ -n "$_ek" ]; then printf '%s\t%s\t%s\t%s\n' "$_eal" "$_ed" "$_ek" "$_et" >> "$VFS_RULES"
      elif [ -n "$_ek" ]; then printf '%s\t%s\t%s\n' "$_eal" "$_ed" "$_ek" >> "$VFS_RULES"
      else printf '%s\t%s\n' "$_eal" "$_ed" >> "$VFS_RULES"; fi
      case "$_ek" in
        new|new_dir|new_symlink) printf '%s\n' "$_eal" >> "$VFS_NEW_LIST" ;;
      esac ;;
    /product/*|/vendor/*|/system_ext/*|/odm/*)
      _eal="/system${_er}"
      if [ -n "$_et" ] && [ -n "$_ek" ]; then printf '%s\t%s\t%s\t%s\n' "$_eal" "$_ed" "$_ek" "$_et" >> "$VFS_RULES"
      elif [ -n "$_ek" ]; then printf '%s\t%s\t%s\n' "$_eal" "$_ed" "$_ek" >> "$VFS_RULES"
      else printf '%s\t%s\n' "$_eal" "$_ed" >> "$VFS_RULES"; fi
      case "$_ek" in
        new|new_dir|new_symlink) printf '%s\n' "$_eal" >> "$VFS_NEW_LIST" ;;
      esac ;;
  esac
}

emit_vfs_dir_rule() {
  _ed_dir="$1"; _ed_rel="$2"
  case "$_ed_rel" in
    ""|/|/system|/vendor|/product|/system_ext|/odm|/system/vendor|/system/product|/system/system_ext|/system/odm)
      return 0 ;;
  esac
  is_stock_exists "$_ed_rel" && return 0
  _ed_ctx=$(resolve_vfs_ctx "$_ed_rel" 1)
  if _ed_dst=$(stage_vfs_new_dir "$_ed_rel" "$_ed_ctx"); then
    emit_vfs_rule_with_aliases "$_ed_rel" "$_ed_dst" "new_dir"
  fi
}

emit_vfs_file_rule() {
  _eo_f="$1"; _eo_rel="$2"
  [ "$(basename "$_eo_f")" = ".replace" ] && return 0
  _eo_ctx=$(resolve_vfs_ctx "$_eo_rel" 0)
  if [ -L "$_eo_f" ]; then
    _eo_lt=$(readlink "$_eo_f" 2>/dev/null || true)
    _eo_dst="$_eo_f"
    if _eo_st=$(stage_vfs_symlink "$_eo_f" "$_eo_rel" "$_eo_ctx"); then
      _eo_dst="$_eo_st"
    fi
    if is_stock_exists "$_eo_rel"; then
      emit_vfs_rule_with_aliases "$_eo_rel" "$_eo_dst" "symlink" "$_eo_lt"
    else
      emit_vfs_rule_with_aliases "$_eo_rel" "$_eo_dst" "new_symlink" "$_eo_lt"
    fi
    return 0
  fi
  [ -f "$_eo_f" ] || return 0
  label_module_sysfile "$_eo_f" "$_eo_rel"
  _eo_dst="$_eo_f"
  if _eo_st=$(stage_vfs_file "$_eo_f" "$_eo_rel" "$_eo_ctx"); then
    _eo_dst="$_eo_st"
  fi
  if is_stock_exists "$_eo_rel"; then
    emit_vfs_rule_with_aliases "$_eo_rel" "$_eo_dst" ""
  else
    emit_vfs_rule_with_aliases "$_eo_rel" "$_eo_dst" "new"
  fi
}

emit_vfs_tree() {
  _et_mod="$1"; _et_root="$2"
  [ -d "$_et_root" ] || return 0
  find "$_et_root" -type d 2>/dev/null | while IFS= read -r _et_it; do
    [ -n "$_et_it" ] && emit_vfs_dir_rule "$_et_it" "${_et_it#$_et_mod}"
  done
  find "$_et_root" \( -type f -o -type l \) 2>/dev/null | while IFS= read -r _et_it; do
    [ -n "$_et_it" ] && emit_vfs_file_rule "$_et_it" "${_et_it#$_et_mod}"
  done
}
cleanup_overlay() {
  if [ -f "$OVL_LIST" ]; then
    awk '{a[NR]=$0} END{for(i=NR;i>=1;i--) if(a[i]!="") print a[i]}' "$OVL_LIST" | while IFS= read -r mp; do
      umount -l "$mp" 2>/dev/null || true
    done
    rm -f "$OVL_LIST"
  fi
}

label_overlay_dir() {
  _odir="$1"
  _mod_root="$2"
  find "$_odir" -type d 2>/dev/null | while IFS= read -r _sd; do
    [ -n "$_sd" ] || continue
    chmod 0755 "$_sd" 2>/dev/null || true
    chcon u:object_r:system_file:s0 "$_sd" 2>/dev/null || true
  done
  find "$_odir" -type f 2>/dev/null | while IFS= read -r _f; do
    [ -n "$_f" ] && label_module_sysfile "$_f" "${_f#$_mod_root}"
  done
}

mount_overlay_subdir() {
  _part="$1"; _sname="$2"
  _raw="/$_part/$_sname"
  [ -d "$_raw" ] || return 1
  _target=$(readlink -f "$_raw" 2>/dev/null || printf '%s' "$_raw")
  [ -d "$_target" ] || return 1
  grep -qxF "$_target" "$OVL_LIST" 2>/dev/null && return 0

  _pmeta=$(stat_meta "$_target")
  _ovl_tmp="$PAYLOAD/.ovl_rules.tmp"
  _ovl_seen="$PAYLOAD/.ovl_path_seen.tmp"
  : > "$_ovl_tmp"
  : > "$_ovl_seen"

  _ldirs=""
  for _d2 in "$MODROOT"/*; do
    [ -d "$_d2" ] || continue
    _id2=$(basename "$_d2")
    case "$_id2" in .*|rezygisk|zygisksu) continue ;; esac
    [ -f "$_d2/disable" ] && continue
    for _cand in "$_d2/$_part/$_sname" "$_d2/system/$_part/$_sname"; do
      [ "$_part" = "system" ] && [ "$_cand" = "$_d2/system/$_part/$_sname" ] && continue
      [ -d "$_cand" ] || continue
      label_overlay_dir "$_cand" "$_d2"
      _ldirs="${_ldirs:+$_ldirs:}$_cand"
      find "$_cand" \( -type f -o -type l -o -type d \) 2>/dev/null | while IFS= read -r _oi; do
        [ -n "$_oi" ] && [ "$_oi" != "$_cand" ] || continue
        _osub="${_oi#$_cand}"
        _oreal="${_target}${_osub}"
        grep -qxF "$_oreal" "$_ovl_seen" 2>/dev/null && continue
        printf '%s\n' "$_oreal" >> "$_ovl_seen"
        if [ -e "$_oreal" ] || [ -L "$_oreal" ]; then
          _ometa=$(stat_meta "$_oreal")
          [ -n "$_ometa" ] && printf '%s\t-\tovl_rep\t%s\n' "$_oreal" "$_ometa" >> "$_ovl_tmp"
        else
          [ -n "$_pmeta" ] && printf '%s\t-\tovl_new\t%s\n' "$_oreal" "$_pmeta" >> "$_ovl_tmp"
        fi
      done
    done
  done
  if [ -n "$_ldirs" ] && mount -t overlay overlay -o "lowerdir=${_ldirs}:${_target}" "$_target" 2>/dev/null; then
    printf '%s\n' "$_target" >> "$OVL_LIST"
    printf '%s\t-\tmount_hide\n' "$_target" >> "$VFS_RULES"
    cat "$_ovl_tmp" >> "$VFS_RULES" 2>/dev/null || true
    rm -f "$_ovl_tmp" "$_ovl_seen"
    return 0
  fi
  rm -f "$_ovl_tmp" "$_ovl_seen"
  return 1
}

apply_overlay_all() {
  cleanup_overlay
  : > "$OVL_LIST"
  for part in system vendor product system_ext odm; do
    for d in "$MODROOT"/*; do
      [ -d "$d" ] || continue
      id=$(basename "$d")
      case "$id" in .*|rezygisk|zygisksu) continue ;; esac
      [ -f "$d/disable" ] && continue
      [ -d "$d/$part" ] || continue
      for sub in "$d/$part"/*; do
        [ -d "$sub" ] || continue
        _sn=$(basename "$sub")
        if [ "$part" = "system" ]; then
          case "$_sn" in
            vendor|product|system_ext|odm)
              for sub2 in "$sub"/*; do
                [ -d "$sub2" ] || continue
                mount_overlay_subdir "$_sn" "$(basename "$sub2")" || true
              done
              continue ;;
          esac
        fi
        mount_overlay_subdir "$part" "$_sn" || true
      done
    done
  done
}

build_vfs_rules_only() {
  for d in "$MODROOT"/*; do
    [ -d "$d" ] || continue
    id=$(basename "$d")
    case "$id" in .*|rezygisk|zygisksu) continue ;; esac
    [ -f "$d/disable" ] && continue
    emit_module_remove_rules "$d"
    for part in system vendor product system_ext odm; do
      root="$d/$part"
      [ -d "$root" ] || continue
      emit_vfs_tree "$d" "$root"
    done
  done
}

handle_both_subdir() {
  _bp="$1"; _bs="$2"
  _bkey="$_bp/$_bs"
  grep -qxF "$_bkey" "$_handled_file" 2>/dev/null && return 0
  printf '%s\n' "$_bkey" >> "$_handled_file"

  _has_new=0
  for d2 in "$MODROOT"/*; do
    [ -d "$d2" ] || continue
    id2=$(basename "$d2")
    case "$id2" in .*|rezygisk|zygisksu) continue ;; esac
    [ -f "$d2/disable" ] && continue
    for _cdir in "$d2/$_bp/$_bs" "$d2/system/$_bp/$_bs"; do
      [ "$_bp" = "system" ] && [ "$_cdir" = "$d2/system/$_bp/$_bs" ] && continue
      [ -d "$_cdir" ] || continue
      while IFS= read -r f; do
        [ -n "$f" ] || continue
        [ "$f" = "$_cdir" ] && continue
        rel="${f#$d2}"
        if [ ! -e "$rel" ] && [ ! -L "$rel" ]; then
          _has_new=1
          break
        fi
      done <<FLIST
$(find "$_cdir" \( -type f -o -type l -o -type d \) 2>/dev/null)
FLIST
      [ "$_has_new" = "1" ] && break
    done
    [ "$_has_new" = "1" ] && break
  done

  if [ "$_has_new" = "1" ] && mount_overlay_subdir "$_bp" "$_bs"; then
    :
  else
    for d2 in "$MODROOT"/*; do
      [ -d "$d2" ] || continue
      id2=$(basename "$d2")
      case "$id2" in .*|rezygisk|zygisksu) continue ;; esac
      [ -f "$d2/disable" ] && continue
      for _cdir in "$d2/$_bp/$_bs" "$d2/system/$_bp/$_bs"; do
        [ "$_bp" = "system" ] && [ "$_cdir" = "$d2/system/$_bp/$_bs" ] && continue
        [ -d "$_cdir" ] || continue
        emit_vfs_tree "$d2" "$_cdir"
      done
    done
  fi
}

apply_both_mounts() {
  cleanup_overlay
  : > "$OVL_LIST"
  _handled_file="$PAYLOAD/.ovl_seen"
  : > "$_handled_file"
  for part in system vendor product system_ext odm; do
    for d in "$MODROOT"/*; do
      [ -d "$d" ] || continue
      id=$(basename "$d")
      case "$id" in .*|rezygisk|zygisksu) continue ;; esac
      [ -f "$d/disable" ] && continue
      [ "$part" = "system" ] && emit_module_remove_rules "$d"
      [ -d "$d/$part" ] || continue
      for item in "$d/$part"/*; do
        [ -e "$item" ] || [ -L "$item" ] || continue
        if [ -f "$item" ] || [ -L "$item" ]; then
          emit_vfs_file_rule "$item" "${item#$d}"
          continue
        fi
        [ -d "$item" ] || continue
        sname=$(basename "$item")
        if [ "$part" = "system" ]; then
          case "$sname" in
            vendor|product|system_ext|odm)
              for sub2 in "$item"/*; do
                [ -e "$sub2" ] || [ -L "$sub2" ] || continue
                if [ -f "$sub2" ] || [ -L "$sub2" ]; then
                  emit_vfs_file_rule "$sub2" "${sub2#$d}"
                elif [ -d "$sub2" ]; then
                  handle_both_subdir "$sname" "$(basename "$sub2")"
                fi
              done
              continue ;;
          esac
        fi
        handle_both_subdir "$part" "$sname"
      done
    done
  done
  rm -f "$_handled_file"
}

sanitize_uids_csv() {
  printf '%s' "${1:-}" | tr ', \t\r\n' '\n\n\n\n\n' | awk '/^[0-9]+$/ && $1 > 0 && $1 <= 2147483647 && !seen[$1]++ { if (c++) printf ","; printf "%s", $1 }'
}

write_su_allow_file() {
  _csv=$(sanitize_uids_csv "${1:-}")
  mkdir -p "$SU_STATE"
  chown 0:0 "$SU_STATE" 2>/dev/null || true
  chmod 0700 "$SU_STATE" 2>/dev/null || true
  _tmp="$SU_ALLOW_FILE.rs_new"
  if [ -n "$_csv" ]; then
    printf '%s\n' "$_csv" | tr ',' '\n' > "$_tmp"
  else
    : > "$_tmp"
  fi
  chown 0:0 "$_tmp" 2>/dev/null || true
  chmod 0600 "$_tmp" 2>/dev/null || true
  mv -f "$_tmp" "$SU_ALLOW_FILE"
  printf '%s' "$_csv"
}

read_su_allow_csv() {
  [ -f "$SU_ALLOW_FILE" ] || return 0
  awk '/^[0-9]+$/ && $1 > 0 && $1 <= 2147483647 && !seen[$1]++ { if (c++) printf ","; printf "%s", $1 }' "$SU_ALLOW_FILE" 2>/dev/null
}

get_su_daemon_pid() {
  [ -f "$SU_PID_FILE" ] || return 0
  _p=$(cat "$SU_PID_FILE" 2>/dev/null | tr -d ' \r\n')
  [ -n "$_p" ] && [ -r "/proc/$_p/cmdline" ] && tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -q 'rs_sud' && printf '%s' "$_p"
}

read_hide_uids_csv() {
  [ "$(read_hide_uids_flag)" = "1" ] || return 0
  _self=$(cat "$SELF_UID_FILE" 2>/dev/null | tr -cd '0-9')
  _allow=$(read_su_allow_csv)
  sanitize_uids_csv "${_allow}${_allow:+,}${_self}"
}

sync_hide_uids_kernel() {
  _hcsv=$(read_hide_uids_csv)
  [ -d /sys/module/rs_vfs/parameters ] || return 0
  run_in_core /system/bin/sh -c '
    [ -e /sys/module/rs_vfs/parameters/hide_uids ] || exit 0
    printf "%s\n" "$1" > /sys/module/rs_vfs/parameters/hide_uids 2>/dev/null || true
  ' _ "$_hcsv" || true
}

sync_hide_zw_kernel() {
  _zw=$(read_hide_zw_flag)
  [ -d /sys/module/rs_vfs/parameters ] || return 0
  run_in_core /system/bin/sh -c '
    [ -e /sys/module/rs_vfs/parameters/hide_zw ] || exit 0
    printf "%s\n" "$1" > /sys/module/rs_vfs/parameters/hide_zw 2>/dev/null || true
  ' _ "$_zw" || true
}

sync_spoof_stat_kernel() {
  _ss=$(read_spoof_stat_flag)
  [ -d /sys/module/rs_vfs/parameters ] || return 0
  run_in_core /system/bin/sh -c '
    [ -e /sys/module/rs_vfs/parameters/spoof_stat ] || exit 0
    printf "%s\n" "$1" > /sys/module/rs_vfs/parameters/spoof_stat 2>/dev/null || true
  ' _ "$_ss" || true
}

sync_hide_mounts_kernel() {
  _hm=$(read_hide_mounts_flag)
  [ -d /sys/module/rs_vfs/parameters ] || return 0
  run_in_core /system/bin/sh -c '
    [ -e /sys/module/rs_vfs/parameters/hide_mounts ] || exit 0
    printf "%s\n" "$1" > /sys/module/rs_vfs/parameters/hide_mounts 2>/dev/null || true
  ' _ "$_hm" || true
}

sync_root_tools_kernel() {
  [ -d /sys/module/rs_vfs/parameters ] || return 0
  _rsu=""
  _rrp=""
  [ -x "$RS_BIN_DIR/su" ] && _rsu="$RS_BIN_DIR/su"
  [ -x "$RS_BIN_DIR/resetprop" ] && _rrp="$RS_BIN_DIR/resetprop"
  run_in_core /system/bin/sh -c '
    [ -e /sys/module/rs_vfs/parameters/root_su ] && printf "%s\n" "$1" > /sys/module/rs_vfs/parameters/root_su 2>/dev/null || true
    [ -e /sys/module/rs_vfs/parameters/root_rp ] && printf "%s\n" "$2" > /sys/module/rs_vfs/parameters/root_rp 2>/dev/null || true
  ' _ "$_rsu" "$_rrp" || true
}

su_write_kernel_params() {
  _tgt="$1"
  _csv="$2"
  _hcsv=$(read_hide_uids_csv)
  run_in_core /system/bin/sh -c '
    [ -d /sys/module/rs_vfs/parameters ] || exit 1
    printf "%s\n" "$1" > /sys/module/rs_vfs/parameters/su_target || exit 1
    printf "%s\n" "$2" > /sys/module/rs_vfs/parameters/su_uids || exit 1
    [ -e /sys/module/rs_vfs/parameters/hide_uids ] && printf "%s\n" "$3" > /sys/module/rs_vfs/parameters/hide_uids 2>/dev/null || true
  ' _ "$_tgt" "$_csv" "$_hcsv"
}

su_cleanup_runtime() {
  if [ -d /sys/module/rs_vfs/parameters ]; then
    _hcsv=$(read_hide_uids_csv)
    run_in_core /system/bin/sh -c '
      printf "\n" > /sys/module/rs_vfs/parameters/su_uids 2>/dev/null || true
      printf "\n" > /sys/module/rs_vfs/parameters/su_target 2>/dev/null || true
      [ -e /sys/module/rs_vfs/parameters/hide_uids ] && printf "%s\n" "$1" > /sys/module/rs_vfs/parameters/hide_uids 2>/dev/null || true
    ' _ "$_hcsv" || true
  fi
  _dpid=$(get_su_daemon_pid)
  [ -n "$_dpid" ] && kill -TERM "$_dpid" 2>/dev/null || true
  sleep 0.15
  for _p in $(find_procs_by_exe rs_sud); do
    kill -KILL "$_p" 2>/dev/null || true
  done
  rm -f "$SU_PID_FILE" "$SU_STATE/rs_sud.md5"
  _dname=$(cat "$SU_DIR_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
  [ -n "$_dname" ] && rm -rf "/data/$_dname"
}

su_ensure_runtime() {
  if [ "$(read_skip_vfs_flag)" = "1" ]; then
    su_cleanup_runtime
    return 0
  fi
  _se_mode="${1:-$(read_se_mode_cfg)}"
  _hide_se=1
  [ "$_se_mode" = "none" ] && _hide_se=0
  _csv=$(read_su_allow_csv)
  if [ -z "$_csv" ]; then
    su_cleanup_runtime
    return 0
  fi
  [ -x "$PAYLOAD/bin/rs_su" ] && [ -x "$PAYLOAD/bin/rs_sud" ] || { echo "ERR: 缺少 rs_su / rs_sud 二进制"; return 4; }

  apply_sepolicy_if_needed || return $?

  mkdir -p "$SU_STATE"
  chown 0:0 "$SU_STATE" 2>/dev/null || true
  chmod 0700 "$SU_STATE" 2>/dev/null || true

  _dname=$(cat "$SU_DIR_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
  if [ "${#_dname}" -lt 8 ]; then
    _dname=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \r\n')
    [ "${#_dname}" -ge 8 ] || _dname="a7c3e91f5b2d8046"
    printf '%s' "$_dname" > "$SU_DIR_FILE"
    chmod 0600 "$SU_DIR_FILE" 2>/dev/null || true
  fi
  _sname=$(cat "$SU_SOCK_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
  if [ "${#_sname}" -lt 8 ]; then
    _sname=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \r\n')
    [ "${#_sname}" -ge 8 ] || _sname="9f4b2a7e1c8d3065"
    printf '%s' "$_sname" > "$SU_SOCK_FILE"
    chmod 0600 "$SU_SOCK_FILE" 2>/dev/null || true
  fi

  _cdir="/data/$_dname"
  _cpath="$_cdir/su"
  mkdir -p "$_cdir" || return 5
  chown 0:0 "$_cdir" 2>/dev/null || true
  chmod 0711 "$_cdir" 2>/dev/null || true
  chcon u:object_r:system_file:s0 "$_cdir" 2>/dev/null || true

  if ! "$PAYLOAD/bin/rs_sud" --patch-client "$PAYLOAD/bin/rs_su" "$_cpath" "$_sname" 2>&1; then
    echo "ERR: patch rs_su 失败"
    return 6
  fi
  chown 0:0 "$_cpath" 2>/dev/null || true
  chmod 0755 "$_cpath" 2>/dev/null || true
  chcon u:object_r:system_file:s0 "$_cpath" 2>/dev/null || true

  _sud_hash=$(md5sum "$PAYLOAD/bin/rs_sud" 2>/dev/null | awk '{print $1}')
  _old_sud_hash=$(cat "$SU_STATE/rs_sud.md5" 2>/dev/null || echo "")
  _dpid=$(get_su_daemon_pid)
  if [ -n "$_dpid" ]; then
    _dexe=$(readlink "/proc/$_dpid/exe" 2>/dev/null || echo "")
    case "$_dexe" in
      *" (deleted)") _dpid="" ;;
    esac
    if [ -n "$_dpid" ] && [ -n "$_sud_hash" ] && [ "$_sud_hash" != "$_old_sud_hash" ]; then
      _dpid=""
    fi
  fi
  if [ -z "$_dpid" ]; then
    for _oldp in $(find_procs_by_exe rs_sud 1); do
      kill -TERM "$_oldp" 2>/dev/null || true
      _wi=0
      while [ "$_wi" -lt 10 ]; do
        kill -0 "$_oldp" 2>/dev/null || break
        sleep 0.05
        _wi=$((_wi + 1))
      done
    done
    rm -f "$SU_PID_FILE"
    install_shims
    if can_run_in_core; then
      setsid /system/bin/runcon u:r:rs_core:s0 "$PAYLOAD/bin/rs_sud" --sock "$_sname" --allow "$SU_ALLOW_FILE" --pidfile "$SU_PID_FILE" --bin-dir "$RS_BIN_DIR" </dev/null >"$SU_LOG" 2>&1 &
    else
      setsid "$PAYLOAD/bin/rs_sud" --sock "$_sname" --allow "$SU_ALLOW_FILE" --pidfile "$SU_PID_FILE" --bin-dir "$RS_BIN_DIR" </dev/null >"$SU_LOG" 2>&1 &
    fi
    _wi=0
    while [ "$_wi" -lt 15 ]; do
      _dpid=$(get_su_daemon_pid)
      [ -n "$_dpid" ] && break
      sleep 0.1
      _wi=$((_wi + 1))
    done
    [ -n "$_dpid" ] || { echo "ERR: rs_sud 启动失败"; cat "$SU_LOG" 2>/dev/null; return 7; }
    [ -n "$_sud_hash" ] && { printf '%s' "$_sud_hash" > "$SU_STATE/rs_sud.md5"; chmod 0600 "$SU_STATE/rs_sud.md5" 2>/dev/null || true; }
  fi

  if ! lsmod 2>/dev/null | grep -q '^rs_vfs '; then
    [ -f "$PAYLOAD/ko/rs_vfs.ko" ] || { echo "ERR: 缺少 rs_vfs.ko"; return 8; }
    [ -f "$PAYLOAD/extra.rules" ] || flatten_sepolicy "$PAYLOAD/extra.rules"
    [ -f "$VFS_RULES" ] || : > "$VFS_RULES"
    _hcsv=$(read_hide_uids_csv)
    _zw=$(read_hide_zw_flag)
    _ss=$(read_spoof_stat_flag)
    _hm=$(read_hide_mounts_flag)
    insmod "$PAYLOAD/ko/rs_vfs.ko" "rules_file=$VFS_RULES" "hide_se=$_hide_se" "hide_zw=$_zw" "spoof_stat=$_ss" "hide_mounts=$_hm" "se_mode=$_se_mode" "hide_file=$PAYLOAD/extra.rules" "delta_file=$SE_DELTA" "su_target=$_cpath" "su_uids=$_csv" "hide_uids=$_hcsv" "root_su=$RS_BIN_DIR/su" "root_rp=$RS_BIN_DIR/resetprop" 2>&1 || {
      echo "ERR: insmod rs_vfs.ko 失败"; return 9;
    }
    dmesg 2>/dev/null | grep 'rs_vfs: active!' | tail -n 1 > "$VFS_STATE_FILE" 2>/dev/null || true
  fi
  su_write_kernel_params "$_cpath" "$_csv" || {
    echo "ERR: 写入内核 su_target/su_uids 失败"
    return 10
  }
  return 0
}

cleanup_vector_dex2oat() {
  if [ -f "$D2O_DIR_FILE" ]; then
    _dd=$(cat "$D2O_DIR_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
    [ -n "$_dd" ] && rm -rf "/data/$_dd"
    rm -f "$D2O_DIR_FILE"
  fi
}

stage_xp_dex2oat() {
  _vbin="$1/bin"
  [ -n "${1:-}" ] && [ -d "$_vbin" ] || return 1
  mkdir -p "$SU_STATE"
  chown 0:0 "$SU_STATE" 2>/dev/null || true
  chmod 0700 "$SU_STATE" 2>/dev/null || true

  _dd=$(cat "$D2O_DIR_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
  if [ "${#_dd}" -lt 8 ]; then
    _dd=$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \r\n')
    [ "${#_dd}" -ge 8 ] || _dd="d2c7e1a94b8f3056"
    printf '%s' "$_dd" > "$D2O_DIR_FILE"
    chmod 0600 "$D2O_DIR_FILE" 2>/dev/null || true
  fi
  _ddir="/data/$_dd"
  mkdir -p "$_ddir" || return 1
  chown 0:0 "$_ddir" 2>/dev/null || true
  chmod 0711 "$_ddir" 2>/dev/null || true
  chcon u:object_r:system_file:s0 "$_ddir" 2>/dev/null || true

  _emitted=0
  for _bn in dex2oat32 dex2oat64; do
    _src="$_vbin/$_bn"
    _dst="$_ddir/$_bn"
    if [ -f "$_src" ]; then
      if [ ! -f "$_dst" ] || ! cmp -s "$_src" "$_dst" 2>/dev/null; then
        _tmp="${_dst}.rs_new"
        rm -f "$_tmp"
        cp -f "$_src" "$_tmp" || { rm -f "$_tmp"; continue; }
        chown 0:2000 "$_tmp" 2>/dev/null || true
        chmod 0755 "$_tmp" 2>/dev/null || true
        chcon u:object_r:dex2oat_exec:s0 "$_tmp" 2>/dev/null || true
        mv -f "$_tmp" "$_dst" || { rm -f "$_tmp"; continue; }
      else
        chown 0:2000 "$_dst" 2>/dev/null || true
        chmod 0755 "$_dst" 2>/dev/null || true
        chcon u:object_r:dex2oat_exec:s0 "$_dst" 2>/dev/null || true
      fi
      printf '/apex/com.android.art/bin/%s\t%s\texec\n' "$_bn" "$_dst" >> "$VFS_RULES"
      _emitted=1
    else
      rm -f "$_dst"
    fi
  done
  [ "$_emitted" = "1" ] && return 0 || return 1
}

apply_vfs_if_needed() {
  vmode="${1:-vfs}"
  semode="${2:-none}"
  xphide="${3:-0}"
  printf '%s' "$semode" > "$SE_MODE_FILE" 2>/dev/null || true
  chmod 0600 "$SE_MODE_FILE" 2>/dev/null || true
  _hide_se=1
  [ "$semode" = "none" ] && _hide_se=0
  VFS_LOADED=$(lsmod 2>/dev/null | grep -q '^rs_vfs ' && echo 1 || echo 0)
  if [ "$(read_skip_vfs_flag)" = "1" ]; then
    su_cleanup_runtime
    cleanup_overlay
    if [ "$VFS_LOADED" = "1" ]; then
      trace_log "[START] rmmod rs_vfs (skip_vfs=1)" sync
      rmmod rs_vfs 2>/dev/null || true
      trace_log "[OK] rmmod rs_vfs done" sync
    fi
    rm -f "$VFS_HASH_FILE" "$VFS_STATE_FILE" "$PAYLOAD/.vfs_mode"
    cleanup_vector_dex2oat
    cleanup_vfs_stage
    trace_log "[INFO] skip_vfs=1: skipping rs_vfs.ko" sync
    return 0
  fi

  _vfs_was_loaded=0
  lsmod 2>/dev/null | grep -q '^rs_vfs ' && _vfs_was_loaded=1
  cp -f "$VFS_NEW_LIST" "$VFS_PREV_NEW" 2>/dev/null || : > "$VFS_PREV_NEW"
  : > "$VFS_NEW_LIST"
  : > "$VFS_RULES"
  case "$vmode" in
    overlay)
      cleanup_vfs_stage
      apply_overlay_all
      ;;
    both)
      apply_both_mounts
      ;;
    *)
      cleanup_overlay
      build_vfs_rules_only
      ;;
  esac

  _d2o_need_clean=0
  _xp_dir=$(find_xp_mod_dirs | head -n 1)
  if [ "$xphide" = "1" ] && [ -n "$_xp_dir" ]; then
    stage_xp_dex2oat "$_xp_dir" || true
  else
    _d2o_need_clean=1
  fi

  if [ -f "$VFS_STAGE_DIR_FILE" ]; then
    _vd_chk=$(cat "$VFS_STAGE_DIR_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
    if [ -n "$_vd_chk" ] && ! grep -q "/data/$_vd_chk/" "$VFS_RULES" 2>/dev/null; then
      cleanup_vfs_stage
    fi
  fi
  [ -f "$PAYLOAD/extra.rules" ] || flatten_sepolicy "$PAYLOAD/extra.rules"
  _ovl_devs=""
  if [ -s "$OVL_LIST" ]; then
    _ovl_devs=$(while IFS= read -r _omp; do
      [ -n "$_omp" ] && stat_meta "$_omp" | cut -d: -f1
    done < "$OVL_LIST" | tr '\n' ',')
  fi

  _pre_su_csv=$(read_su_allow_csv)
  _pre_su_d=$(cat "$SU_DIR_FILE" 2>/dev/null | tr -cd 'A-Za-z0-9')
  _pre_hcsv=$(read_hide_uids_csv)
  _zw=$(read_hide_zw_flag)
  _ss=$(read_spoof_stat_flag)
  _hm=$(read_hide_mounts_flag)

  _need_rs_vfs=0
  if [ "$_hide_se" = "1" ] || [ "$_zw" = "1" ] || [ "$_ss" = "1" ] || [ -s "$OVL_LIST" ] || [ -s "$VFS_RULES" ] || [ -n "$_pre_su_csv" ] || [ -n "$_pre_hcsv" ]; then
    _need_rs_vfs=1
  fi

  if [ "$_need_rs_vfs" = "0" ]; then
    [ "$VFS_LOADED" = "1" ] && rmmod rs_vfs 2>/dev/null || true
    rm -f "$VFS_HASH_FILE" "$VFS_STATE_FILE"
  else
    VKO_H=$(md5sum "$PAYLOAD/ko/rs_vfs.ko" 2>/dev/null | awk '{print $1}')
    VRU_H=$(md5sum "$VFS_RULES" 2>/dev/null | awk '{print $1}')
    ERU_H=$(md5sum "$PAYLOAD/extra.rules" 2>/dev/null | awk '{print $1}')
    SDELTA_H=$(md5sum "$SE_DELTA" 2>/dev/null | awk '{print $1}')
    CUR_VH="${VKO_H}_${VRU_H}_${ERU_H}_${SDELTA_H}_${semode}_${_ovl_devs}"
    OLD_VH=$(cat "$VFS_HASH_FILE" 2>/dev/null || echo "")

    if [ "$VFS_LOADED" != "1" ] || [ "$CUR_VH" != "$OLD_VH" ]; then
      if [ "$VFS_LOADED" = "1" ]; then
        trace_log "[START] rmmod rs_vfs (reload)" sync
        rmmod rs_vfs 2>/dev/null || true
        trace_log "[OK] rmmod rs_vfs done" sync
      fi
      [ -f "$PAYLOAD/ko/rs_vfs.ko" ] || { echo "ERR: 缺少 rs_vfs.ko"; return 4; }
      _vr_lines=$(wc -l < "$VFS_RULES" 2>/dev/null | tr -d ' ')
      trace_log "[START] insmod rs_vfs.ko vmode=$vmode se_mode=$semode hide_se=$_hide_se hide_zw=$_zw spoof_stat=$_ss vfs_lines=${_vr_lines:-0}" sync
      if [ -n "$_pre_su_csv" ] && [ -n "$_pre_su_d" ] && [ -x "/data/$_pre_su_d/su" ]; then
        insmod "$PAYLOAD/ko/rs_vfs.ko" "rules_file=$VFS_RULES" "hide_se=$_hide_se" "hide_zw=$_zw" "spoof_stat=$_ss" "hide_mounts=$_hm" "se_mode=$semode" "hide_file=$PAYLOAD/extra.rules" "delta_file=$SE_DELTA" "su_target=/data/$_pre_su_d/su" "su_uids=$_pre_su_csv" "hide_uids=$_pre_hcsv" "root_su=$RS_BIN_DIR/su" "root_rp=$RS_BIN_DIR/resetprop" 2>&1 || {
          trace_log "[ERR] insmod rs_vfs.ko failed" sync
          echo "ERR: insmod rs_vfs.ko 失败"; return 5;
        }
      else
        insmod "$PAYLOAD/ko/rs_vfs.ko" "rules_file=$VFS_RULES" "hide_se=$_hide_se" "hide_zw=$_zw" "spoof_stat=$_ss" "hide_mounts=$_hm" "se_mode=$semode" "hide_file=$PAYLOAD/extra.rules" "delta_file=$SE_DELTA" "hide_uids=$_pre_hcsv" "root_su=$RS_BIN_DIR/su" "root_rp=$RS_BIN_DIR/resetprop" 2>&1 || {
          trace_log "[ERR] insmod rs_vfs.ko failed" sync
          echo "ERR: insmod rs_vfs.ko 失败"; return 5;
        }
      fi
      trace_log "[OK] insmod rs_vfs.ko active" sync
      _vfs_dm=$(dmesg 2>/dev/null | grep 'rs_vfs:' | tail -n 2 | tr '\r\n' '  ' | cut -c1-220)
      [ -n "$_vfs_dm" ] && trace_log "[PROBE] $_vfs_dm" sync
      _vfs_st=$(cat /sys/module/rs_vfs/parameters/stats 2>/dev/null | tr -d '\r\n' | cut -c1-220)
      [ -n "$_vfs_st" ] && trace_log "[PROBE] rs_vfs_stats $_vfs_st" sync
      dmesg 2>/dev/null | grep 'rs_vfs: active!' | tail -n 1 > "$VFS_STATE_FILE" 2>/dev/null || true
      printf '%s' "$CUR_VH" > "$VFS_HASH_FILE"
    fi
  fi

  [ "${_d2o_need_clean:-0}" = "1" ] && cleanup_vector_dex2oat

  printf '%s' "$vmode" > "$PAYLOAD/.vfs_mode" 2>/dev/null || true
  if ! su_ensure_runtime "$semode"; then
    echo "WARN: su_ensure_runtime 失败 (rc=$?)" >&2
  fi
  sync_hide_uids_kernel
  sync_hide_zw_kernel
  sync_spoof_stat_kernel
  sync_hide_mounts_kernel
  sync_root_tools_kernel
  return 0
}

stop_existing_nya() {
  if [ -x "$MODDIR/bin/zygiskd64" ]; then
    run_in_core "$MODDIR/bin/zygiskd64" stage soft-reboot >/dev/null 2>&1 || true
  fi
  _wi=0
  while [ "$_wi" -lt 10 ]; do
    _alive=$(find_procs_by_exe zygiskd64 1)
    [ -z "$_alive" ] && break
    sleep 0.1
    _wi=$((_wi + 1))
  done
  for _p in $(find_procs_by_exe zygiskd64 1); do
    if [ -r "/proc/$_p/cmdline" ] && tr '\0' ' ' < "/proc/$_p/cmdline" 2>/dev/null | grep -qE '(^| )monitor( |$)'; then
      kill -TERM "$_p" 2>/dev/null || true
    fi
  done
  sleep 0.2
}

sync_nya_core_files() {
  _want_mode="$1"
  if [ ! -f "$PAYLOAD/nyazygisk/bin/zygiskd64" ] || \
     [ ! -f "$PAYLOAD/nyazygisk/bin/zygisk-ptrace64" ] || \
     [ ! -f "$PAYLOAD/nyazygisk/lib64/libzygisk.so" ]; then
    echo "ERR: 缺少 NyaZygisk 核心载荷"
    return 4
  fi

  [ -d "$MODROOT/rezygisk" ] && touch "$MODROOT/rezygisk/disable" 2>/dev/null || true
  mkdir -p /data/adb "$MODROOT" "$MODDIR/bin" "$MODDIR/lib64"
  chcon u:object_r:adb_data_file:s0 /data/adb "$MODROOT" "$MODDIR" 2>/dev/null || true
  chown 0:0 "$MODDIR" "$MODDIR/bin" "$MODDIR/lib64" 2>/dev/null || true
  chmod 0755 "$MODDIR" "$MODDIR/bin" "$MODDIR/lib64"

  atomic_cp_if_changed "$PAYLOAD/nyazygisk/bin/zygiskd64" "$MODDIR/bin/zygiskd64" 0755 u:object_r:system_file:s0 || return 5
  atomic_cp_if_changed "$PAYLOAD/nyazygisk/bin/zygisk-ptrace64" "$MODDIR/bin/zygisk-ptrace64" 0755 u:object_r:system_file:s0 || return 5
  atomic_cp_if_changed "$PAYLOAD/nyazygisk/lib64/libzygisk.so" "$MODDIR/lib64/libzygisk.so" 0644 u:object_r:system_lib_file:s0 || return 5
  case "$(get_cpu_abis)" in
    *armeabi-v7a*)
      if [ -f "$PAYLOAD/nyazygisk/bin/zygiskd32" ] && \
         [ -f "$PAYLOAD/nyazygisk/bin/zygisk-ptrace32" ] && \
         [ -f "$PAYLOAD/nyazygisk/lib/libzygisk.so" ]; then
        mkdir -p "$MODDIR/lib"
        chown 0:0 "$MODDIR/lib" 2>/dev/null || true
        chmod 0755 "$MODDIR/lib"
        atomic_cp_if_changed "$PAYLOAD/nyazygisk/bin/zygiskd32" "$MODDIR/bin/zygiskd32" 0755 u:object_r:system_file:s0 || return 5
        atomic_cp_if_changed "$PAYLOAD/nyazygisk/bin/zygisk-ptrace32" "$MODDIR/bin/zygisk-ptrace32" 0755 u:object_r:system_file:s0 || return 5
        atomic_cp_if_changed "$PAYLOAD/nyazygisk/lib/libzygisk.so" "$MODDIR/lib/libzygisk.so" 0644 u:object_r:system_lib_file:s0 || return 5
      fi
      ;;
  esac
  [ -f "$PAYLOAD/nyazygisk/module.prop" ] && atomic_cp_if_changed "$PAYLOAD/nyazygisk/module.prop" "$MODDIR/module.prop" 0644 ""

  write_core_mode_config "$_want_mode"
  sync_bridge_files "$_want_mode"
  return 0
}

start_nya_monitor_sync() {
  _want_mode="$1"
  _old_mpids=" $(find_procs_by_exe zygiskd64 | tr '\n' ' ') "
  cd "$MODDIR" || return 5
  : > "$MON_LOG"
  trace_log "[START] zygiskd64 stage post-fs-data (mode=$_want_mode)" sync
  (
    unset ZYGISK_ENABLED
    exec </dev/null >>"$MON_LOG" 2>&1
    run_in_core "$MODDIR/bin/zygiskd64" stage post-fs-data
  ) &
  _stage_pid=$!

  _stage_done=0
  _stage_rc=0
  _ready=0
  MPID=""; BRIDGE=0; TRACER=0
  _wi=0
  while [ "$_wi" -lt 50 ]; do
    if [ "$_stage_done" = "0" ] && ! kill -0 "$_stage_pid" 2>/dev/null; then
      wait "$_stage_pid" 2>/dev/null
      _stage_rc=$?
      _stage_done=1
    fi

    MPID=""
    for _cand in $(find_procs_by_exe zygiskd64 1); do
      case "$_old_mpids" in
        *" $_cand "*) continue ;;
      esac
      MPID="$_cand"
      break
    done
    [ -z "$MPID" ] && MPID=$(find_procs_by_exe zygiskd64 1 | head -n 1)

    BRIDGE=$(get_pid1_bridge)
    TRACER=$(get_tracer)

    if [ "$_stage_done" = "1" ] && [ -n "$MPID" ]; then
      if [ "$_want_mode" = "ptrace" ]; then
        [ -n "$TRACER" ] && [ "$TRACER" != "0" ] && { _ready=1; break; }
      else
        if [ "$BRIDGE" -gt 0 ] 2>/dev/null || { [ -n "$TRACER" ] && [ "$TRACER" != "0" ]; }; then
          _ready=1
          break
        fi
      fi
    fi
    if [ "$_stage_done" = "1" ] && [ "$_stage_rc" != "0" ]; then
      break
    fi
    sleep 0.2
    _wi=$((_wi + 1))
  done

  if [ "$_stage_done" = "0" ]; then
    kill -TERM "$_stage_pid" 2>/dev/null || true
    wait "$_stage_pid" 2>/dev/null || true
  fi
  _p1st=$(awk '/^State:/{print $2}' /proc/1/status 2>/dev/null)
  if [ "$_ready" = "1" ]; then
    _mdom=""
    [ -n "$MPID" ] && _mdom=$(cat "/proc/$MPID/attr/current" 2>/dev/null | tr -d '\000\015\n')
    trace_log "[OK] monitor ready MPID=$MPID dom=${_mdom:-?} bridge=$BRIDGE tracer=$TRACER p1=${_p1st:-?} stage_rc=$_stage_rc" sync
    return 0
  fi
  trace_log "[ERR] monitor not ready MPID=$MPID bridge=$BRIDGE tracer=$TRACER p1=${_p1st:-?} stage_rc=$_stage_rc" sync
  if [ -s "$MON_LOG" ]; then
    _ml=$(tail -n 3 "$MON_LOG" 2>/dev/null | tr '\r\n\t' '   ' | cut -c1-220)
    [ -n "$_ml" ] && trace_log "[PROBE] stage_log=$_ml" sync
  fi
  return 6
}

case "$CMD" in
  status)
    echo "UID=$(id -u 2>/dev/null)"
    echo "CTX=$(cat /proc/self/attr/current 2>/dev/null)"
    echo "KERNEL=$(uname -r 2>/dev/null)"
    echo "SELINUX=$(getenforce 2>/dev/null)"
    echo "SE_STATUS=$(od -An -tu4 -N16 /sys/fs/selinux/status 2>/dev/null | tr '\n' ' ' | awk '{$1=$1;print}')"
    echo "ZF_TYPE_OK=$(check_zygisk_file_type)"
    echo "RS_CORE_OK=$(check_rs_core_domain)"
    TRACER=$(get_tracer); BRIDGE=$(get_pid1_bridge)
    echo "TRACER_PID=$TRACER"
    echo "PID1_BRIDGE=$BRIDGE"

    set -- $(get_nya_pids)
    MPID="${1:-}"; DPID="${2:-}"
    echo "MON_PID=$MPID"
    echo "D64_PID=$DPID"
    CORE_DOM=""
    [ -n "$MPID" ] && CORE_DOM=$(cat "/proc/$MPID/attr/current" 2>/dev/null | tr -d '\0\n')
    echo "CORE_DOMAIN=$CORE_DOM"

    RUN_MODE="Stopped"
    if [ -n "$MPID" ]; then
      if [ "$BRIDGE" -gt 0 ] 2>/dev/null; then RUN_MODE="Agent"
      elif [ -n "$TRACER" ] && [ "$TRACER" -gt 0 ] 2>/dev/null; then RUN_MODE="Ptrace"
      else RUN_MODE="Starting"; fi
    fi
    echo "RUN_MODE=$RUN_MODE"

    CFG_MODE="agent"
    [ -f "$WORKDIR/config.prop" ] && grep -q '^init_agent=0' "$WORKDIR/config.prop" 2>/dev/null && CFG_MODE="ptrace"
    echo "CFG_MODE=$CFG_MODE"

    Z64=$(get_pid1_zygote64)
    Z64_INJ=0
    [ -n "$Z64" ] && grep -qE 'libzygisk\.so|\.nz/lib64' "/proc/$Z64/maps" 2>/dev/null && Z64_INJ=1
    echo "Z64_PID=$Z64"
    echo "Z64_INJ=$Z64_INJ"
    CORE_VER=$(clean_val "$(grep '^version=' "$PAYLOAD/nyazygisk/module.prop" 2>/dev/null | head -n1 | cut -d= -f2-)")
    [ -z "$CORE_VER" ] && CORE_VER=$(clean_val "$(grep '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2-)")
    echo "CORE_VER=$CORE_VER"

    _vfs_ld=0; lsmod 2>/dev/null | grep -q '^rs_vfs ' && _vfs_ld=1
    _ovl_c=0; [ -s "$OVL_LIST" ] && _ovl_c=$(wc -l < "$OVL_LIST" 2>/dev/null | tr -d ' ')
    [ -z "$_ovl_c" ] && _ovl_c=0
    _open_c=0
    if [ "$_vfs_ld" = "1" ] && [ -f "$VFS_RULES" ]; then
      _vc=$(wc -l < "$VFS_RULES" 2>/dev/null | tr -d ' '); [ -z "$_vc" ] && _vc=0
      _ec=$(awk -F'\t' '$3=="exec"||$3=="ovl_rep"||$3=="ovl_new"{c++} END{print c+0}' "$VFS_RULES" 2>/dev/null); [ -z "$_ec" ] && _ec=0
      _open_c=$((_vc - _ec))
    fi
    _cfg_mnt=$(cat "$PAYLOAD/.vfs_mode" 2>/dev/null | tr -d ' \r\n')
    _mnt_act="none"
    if [ "$_vfs_ld" = "1" ] || [ "$_ovl_c" -gt 0 ]; then
      case "$_cfg_mnt" in
        both) _mnt_act="both" ;;
        overlay) _mnt_act="overlay" ;;
        vfs) _mnt_act="vfs" ;;
        *)
          if [ "$_ovl_c" -gt 0 ] && [ "$_open_c" -gt 0 ]; then _mnt_act="both"
          elif [ "$_ovl_c" -gt 0 ]; then _mnt_act="overlay"
          elif [ "$_vfs_ld" = "1" ]; then _mnt_act="vfs"; fi
          ;;
      esac
    fi
    echo "MOUNT_ACTIVE=$_mnt_act"

    _se_act="off"
    if [ "$_vfs_ld" = "1" ]; then
      LAST_VFS=$(dmesg 2>/dev/null | grep 'rs_vfs: active!' | tail -n 1)
      [ -z "$LAST_VFS" ] && [ -f "$VFS_STATE_FILE" ] && LAST_VFS=$(cat "$VFS_STATE_FILE" 2>/dev/null)
      if [ -n "$LAST_VFS" ]; then
        _sm=$(printf '%s\n' "$LAST_VFS" | sed -n 's/.*mode=\([^ ]*\).*/\1/p')
        case "$_sm" in
          bl_fast) _se_act="bl_fast" ;;
          kp_*) _se_act="kprobe" ;;
          *) _se_act="off" ;;
        esac
      fi
    fi
    echo "SE_MODE_ACTIVE=$_se_act"

    _vfs_stats=""
    if [ "$_vfs_ld" = "1" ] && [ -r /sys/module/rs_vfs/parameters/stats ]; then
      _vfs_stats=$(cat /sys/module/rs_vfs/parameters/stats 2>/dev/null | tr -d '\r\n')
    fi
    echo "VFS_STATS=$_vfs_stats"
    echo "OVL_COUNT=$_ovl_c"

    _sr_fail=0
    if [ -s "$REBOOT_LOG" ] && grep -qE '^\[.*\] ERR:|t\+15s .*INJ=0' "$REBOOT_LOG" 2>/dev/null; then
      grep -qE 't\+15s .*INJ=1' "$REBOOT_LOG" 2>/dev/null || _sr_fail=1
    fi
    echo "SOFT_REBOOT_FAILED=$_sr_fail"

    LOADED_CSV=""
    [ "$Z64_INJ" = "1" ] && [ -f "$LOADED_STAMP" ] && LOADED_CSV=$(tr '\n' ',' < "$LOADED_STAMP" | sed 's/,$//')
    echo "LOADED_MODS=$LOADED_CSV"
    ;;

  start)
    escape_cgroup "$$"
    WANT_MODE="${ARG2:-agent}"
    VFS_MODE="${ARG3:-vfs}"
    SE_MODE="${ARG4:-none}"
    XP_HIDE="${ARG5:-0}"
    SKIP_NYA=$(read_skip_nya_flag)
    SKIP_SE=$(read_skip_sepolicy_flag)
    SKIP_VFS=$(read_skip_vfs_flag)
    trace_log "[START] cmd=start mode=$WANT_MODE vfs=$VFS_MODE se=$SE_MODE xp_hide=$XP_HIDE skip_nya=$SKIP_NYA skip_se=$SKIP_SE skip_vfs=$SKIP_VFS id=$(id 2>/dev/null | tr ' ' '_')" sync

    apply_sepolicy_if_needed || exit $?
    if [ "$SKIP_NYA" != "1" ] && ! can_enter_core; then
      [ "${_PROBED_RS_CORE:-0}" = "1" ] || probe_rs_core_transition
      _cur_d=$(cat /proc/self/attr/current 2>/dev/null | tr -d '\000\015\n')
      trace_log "[ERR] abort start($WANT_MODE): cannot enter u:r:rs_core:s0 (cur=${_cur_d:-?}, skip_se=$SKIP_SE)" sync
      if [ "$SKIP_SE" = "1" ]; then
        echo "ERR: 已开启不加载 rz_sepolicy.ko（实验性），无法切入 u:r:rs_core:s0。如需启动请关闭该选项或同时开启不挂载 NyaZygisk。"
      else
        echo "ERR: 当前环境无法切入 u:r:rs_core:s0 域（仍为 ${_cur_d:-?}），会导致软重启黑屏，已中止启动。请导出诊断报告反馈。"
      fi
      exit 8
    fi
    install_shims
    apply_vfs_if_needed "$VFS_MODE" "$SE_MODE" "$XP_HIDE" || exit $?
    stop_existing_nya
    if [ "$SKIP_NYA" = "1" ]; then
      rm -f "$REBOOT_LOG"
      trace_log "[OK] cmd=start done (exp: skip_nya=$SKIP_NYA skip_se=$SKIP_SE skip_vfs=$SKIP_VFS)" sync
      echo "OK: 当前处于实验环境 (skip_nya=$SKIP_NYA skip_se=$SKIP_SE skip_vfs=$SKIP_VFS)"
    else
      sync_nya_core_files "$WANT_MODE" || exit $?
      if ! start_nya_monitor_sync "$WANT_MODE"; then
        echo "ERR: NyaZygisk monitor 未就绪 (mode=$WANT_MODE MPID=$MPID bridge=$BRIDGE tracer=$TRACER stage_rc=${_stage_rc:-?})"
        cat "$MON_LOG" 2>/dev/null
        exit 6
      fi
      rm -f "$REBOOT_LOG"
      trace_log "[OK] cmd=start done MPID=$MPID" sync
      echo "OK: NyaZygisk 已启动 (PID=$MPID)"
    fi
    ;;

  stop)
    escape_cgroup "$$"
    trace_log "[START] cmd=stop" sync
    stop_existing_nya
    su_cleanup_runtime
    cleanup_overlay
    if lsmod 2>/dev/null | grep -q '^rs_vfs '; then
      rmmod rs_vfs 2>/dev/null || echo "WARN: rmmod rs_vfs 失败" >&2
    fi
    cleanup_vector_dex2oat
    cleanup_vfs_stage
    rm -rf "$RS_BIN_DIR" /data/adb/.rs_bin
    rm -f "$VFS_HASH_FILE" "$VFS_STATE_FILE" "$PAYLOAD/.vfs_mode"
    trace_log "[OK] cmd=stop done" sync
    echo "OK: 核心与驱动已停止"
    ;;

  sync_extra_flags)
    _zw="${ARG2:-0}"
    _hu="${ARG3:-0}"
    _ss="${ARG4:-0}"
    _hm="${ARG5:-$(read_hide_mounts_flag)}"
    [ "$_zw" = "1" ] || _zw="0"
    [ "$_hu" = "1" ] || _hu="0"
    [ "$_ss" = "1" ] || _ss="0"
    [ "$_hm" = "0" ] || _hm="1"
    printf '%s' "$_zw" > "$HIDE_ZW_FILE"
    printf '%s' "$_hu" > "$HIDE_UIDS_FILE"
    printf '%s' "$_ss" > "$SPOOF_STAT_FILE"
    printf '%s' "$_hm" > "$HIDE_MOUNTS_FILE"
    chmod 0600 "$HIDE_ZW_FILE" "$HIDE_UIDS_FILE" "$SPOOF_STAT_FILE" "$HIDE_MOUNTS_FILE" 2>/dev/null || true
    _live=0
    if [ -d /sys/module/rs_vfs/parameters ]; then
      sync_hide_zw_kernel
      sync_hide_uids_kernel
      sync_spoof_stat_kernel
      sync_hide_mounts_kernel
      _live=1
    fi
    echo "OK: zw=$_zw hide_uids=$_hu spoof_stat=$_ss hide_mounts=$_hm live=$_live"
    ;;

  clear_logs)
    rm -f "$REBOOT_LOG" "$MON_LOG" "$SU_LOG" "$TRACE_LOG" "$TRACE_PREV" "$PAYLOAD"/svc_*.log
    echo "OK: 日志已清空"
    ;;

  set_trace_enabled)
    _en="${ARG2:-1}"
    [ "$_en" = "0" ] || _en="1"
    printf '%s' "$_en" > "$TRACE_EN_FILE"
    chmod 0600 "$TRACE_EN_FILE" 2>/dev/null || true
    echo "OK: trace=$_en"
    ;;

  diag_report)
    echo "# Modules Toolbox 诊断报告"
    echo "- 生成时间: $(date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null)"
    echo "- boot_id: $(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
    echo "- uptime: $(cat /proc/uptime 2>/dev/null)"
    echo "- 设备/品牌/代号: $(getprop ro.product.manufacturer) / $(getprop ro.product.model) ($(getprop ro.product.device))"
    echo "- SoC/平台/ABI: $(getprop ro.board.platform) / $(getprop ro.product.cpu.abilist)"
    echo "- Android/SDK/first_api: $(getprop ro.build.version.release) / $(getprop ro.build.version.sdk) / $(getprop ro.product.first_api_level)"
    echo "- 页大小: $(getconf PAGE_SIZE 2>/dev/null || echo unknown)"
    echo ""
    print_crash_banner
    echo "## 1. Root 与 SELinux 环境"
    echo '```text'
    echo "id: $(id 2>/dev/null)"
    echo "getenforce: $(getenforce 2>/dev/null)"
    echo "selinux_status: $(od -An -tu4 -N16 /sys/fs/selinux/status 2>/dev/null | tr '\n' ' ' | awk '{$1=$1;print}')"
    echo "RS_CORE_OK=$(check_rs_core_domain) ZF_TYPE_OK=$(check_zygisk_file_type)"
    echo "proc_self_sec: NNP=$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null) Seccomp=$(awk '/^Seccomp:/{print $2}' /proc/self/status 2>/dev/null) CapEff=$(awk '/^CapEff:/{print $2}' /proc/self/status 2>/dev/null)"
    _su_w=$(command -v su 2>/dev/null || echo none)
    echo "su_bin: $_su_w ($([ -e "$_su_w" ] && ls -l "$_su_w" 2>/dev/null || echo not_on_disk))"
    echo "attr_pre: exec=[$(cat /proc/self/attr/exec 2>&1 | tr '\000\r\n\t' '    ')] prev=[$(cat /proc/self/attr/prev 2>&1 | tr '\000\r\n\t' '    ')]"
    echo "runcon_bin: $(ls -l /system/bin/runcon /system/bin/sh 2>&1 | tr '\n' '; ')"
    if [ -x /system/bin/runcon ]; then
      _drco=$(/system/bin/runcon u:r:rs_core:s0 /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null || id 2>/dev/null' 2>&1)
      _drce=$?
      echo "runcon_probe: rc=$_drce out=$(printf '%s' "$_drco" | tr '\r\n\t' '   ')"
    else
      echo "runcon_probe: missing"
    fi
    echo "su_allow_uids: $(read_su_allow_csv)"
    echo "hide_zw=$(read_hide_zw_flag) hide_uids=$(read_hide_uids_flag) spoof_stat=$(read_spoof_stat_flag) hide_mounts=$(read_hide_mounts_flag) se_mode_cfg=$(read_se_mode_cfg) skip_nya=$(read_skip_nya_flag) skip_se=$(read_skip_sepolicy_flag) skip_vfs=$(read_skip_vfs_flag)"
    echo "rs_bin: $(ls -l "$RS_BIN_DIR" 2>/dev/null | tr '\n' '; ' || echo none)"
    echo '```'
    echo ""
    echo "## 2. 核心与模块运行态"
    echo '```text'
    _lz=$(get_pid1_zygote64)
    _linj=0; [ -n "$_lz" ] && grep -qE 'libzygisk\.so|\.nz/lib64' "/proc/$_lz/maps" 2>/dev/null && _linj=1
    _lmon=$(find_procs_by_exe zygiskd64 1 | tr '\n' ',' | sed 's/,$//')
    echo "Z64=$_lz INJ=$_linj TRACER=$(get_tracer) BRIDGE=$(get_pid1_bridge) MON=$_lmon SUD=$(get_su_daemon_pid)"
    echo "init_proc: State=$(awk '/^State:/{print $2}' /proc/1/status 2>/dev/null) TracerPid=$(get_tracer) wchan=$(cat /proc/1/wchan 2>/dev/null | tr -d '\000\015\n') svc_zygote=$(getprop init.svc.zygote 2>/dev/null)"
    for _mp in $(find_procs_by_exe zygiskd64) $(find_procs_by_exe zygisk-ptrace64); do
      [ -r "/proc/$_mp/status" ] || continue
      echo "core_proc $_mp: ppid=$(awk '/^PPid:/{print $2}' "/proc/$_mp/status" 2>/dev/null) st=$(awk '/^State:/{print $2}' "/proc/$_mp/status" 2>/dev/null) tr=$(awk '/^TracerPid:/{print $2}' "/proc/$_mp/status" 2>/dev/null) dom=$(cat "/proc/$_mp/attr/current" 2>/dev/null | tr -d '\000\015\n') wchan=$(cat "/proc/$_mp/wchan" 2>/dev/null | tr -d '\000\015\n')"
    done
    echo "CORE_VER=$(clean_val "$(grep '^version=' "$MODDIR/module.prop" 2>/dev/null | head -n1 | cut -d= -f2-)")"
    echo "WORKDIR_LS: $(ls -ld "$WORKDIR" 2>/dev/null || echo missing)"
    echo "NYA_FILES: $(/system/bin/ls -la "$MODDIR/bin" "$MODDIR/lib" "$MODDIR/lib64" 2>&1 | tr '\r\n' '; ' | cut -c1-1500)"
    echo "config.prop: $([ -r "$WORKDIR/config.prop" ] && tr '\n' ' ' < "$WORKDIR/config.prop" 2>/dev/null || echo none)"
    [ -r /sys/module/rs_vfs/parameters/stats ] && echo "rs_vfs_stats: $(cat /sys/module/rs_vfs/parameters/stats 2>/dev/null)"
    [ -s "$OVL_LIST" ] && { echo "ovl_mounts:"; cat "$OVL_LIST" 2>/dev/null; }
    echo "--- modules (metadata only) ---"
    for _md in "$MODROOT"/*; do
      [ -d "$_md" ] || continue
      _mid=$(basename "$_md"); case "$_mid" in .*) continue ;; esac
      _mv=$(grep '^version=' "$_md/module.prop" 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '\r')
      _mstate="enabled"; [ -f "$_md/disable" ] && _mstate="disabled"
      echo "  $_mid ($_mv) [$_mstate]"
    done
    echo '```'
    echo ""
    echo "## 3. 崩溃哨兵与 pstore"
    echo '```text'
    [ -f "$WORKDIR/.abort_msg" ] && { echo "[.nz/.abort_msg]"; cat "$WORKDIR/.abort_msg" 2>/dev/null; } || echo ".nz/.abort_msg: (none)"
    [ -f "$WORKDIR/.injecting" ] && { echo "[.nz/.injecting]"; cat "$WORKDIR/.injecting" 2>/dev/null; } || echo ".nz/.injecting: (none)"
    echo "[/sys/fs/pstore]"
    ls -la /sys/fs/pstore/ 2>/dev/null || echo "(unavailable)"
    for _pf in /sys/fs/pstore/console-ramoops* /sys/fs/pstore/dmesg-ramoops*; do
      [ -r "$_pf" ] || continue
      echo "--- $_pf (oops window, hex dumps filtered) ---"
      awk '
        function is_hex_dump(s) {
          if (s ~ /(\]| )(X[0-9]+|PC|LR|SP|PSTATE): 0x[0-9a-fA-F]+:[[:space:]]*$/) return 1
          if (s ~ /(^|\]| )[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]: [0-9a-fA-F]+ [0-9a-fA-F]+ [0-9a-fA-F]+ [0-9a-fA-F]+ [0-9a-fA-F]+/) return 1
          return 0
        }
        {
          lines[++n] = $0
          if ($0 ~ /Unable to handle|Internal error|Kernel panic|Oops:|BUG:|---\[ cut here/) last_hdr = n
          if ($0 ~ /Call trace:/) last_ct = n
        }
        END {
          start = 1
          if (last_hdr > 0) {
            start = (last_hdr > 3) ? last_hdr - 3 : 1
          } else if (last_ct > 0) {
            start = (last_ct > 60) ? last_ct - 60 : 1
          } else if (n > 120) {
            start = n - 119
          }
          kept = 0
          for (i = start; i <= n; i++) {
            if (is_hex_dump(lines[i])) continue
            out[++kept] = lines[i]
          }
          if (kept > 180) {
            for (i = 1; i <= 100; i++) print out[i]
            print "... (truncated " (kept - 160) " middle lines) ..."
            for (i = kept - 59; i <= kept; i++) print out[i]
          } else {
            for (i = 1; i <= kept; i++) print out[i]
          }
        }
      ' "$_pf" 2>/dev/null
    done
    echo '```'
    echo ""
    echo "## 4. 内核动态画像（全内核 / 魔改机型适配参考）"
    echo '```text'
    echo "uname -a: $(uname -a 2>/dev/null)"
    echo "/proc/version: $(cat /proc/version 2>/dev/null)"
    echo "btf_vmlinux: $(ls -lh /sys/kernel/btf/vmlinux 2>/dev/null || echo none)"
    echo "api_hints: vendor_sdk=$(getprop ro.vendor.build.version.sdk) board_api=$(getprop ro.board.api_level) first_api=$(getprop ro.product.first_api_level)"
    echo "--- /proc/config.gz (key options) ---"
    if [ -r /proc/config.gz ]; then
      zcat /proc/config.gz 2>/dev/null | grep -E '^(# )?CONFIG_(KPROBES|KRETPROBES|MODULES|MODVERSIONS|MODULE_UNLOAD|CFI_CLANG|LTO_CLANG|SHADOW_CALL_STACK|ARM64_PTR_AUTH|ARM64_BTI|OVERLAY_FS|DEBUG_INFO_BTF|RANDSTRUCT|THREAD_INFO_IN_TASK|SECURITY_SELINUX|TRIM_UNUSED_KSYMS|RANDOMIZE_MODULE_REGION_FULL|KPROBE_EVENTS|IKCONFIG)(=| is not set)'
    else
      echo "(无 /proc/config.gz)"
    fi
    echo "--- /proc/kallsyms symbol check ---"
    if [ -r /proc/kallsyms ]; then
      for _sym in kallsyms_lookup_name selinux_state avc_ss_reset avtab_search_node ebitmap_set_bit symtab_insert do_filp_open filename_lookup do_execveat_common security_context_to_sid_core security_context_to_sid sel_write_access selinux_transaction_write selinux_setprocattr selinux_inode_setxattr aarch64_insn_patch_text_nosync; do
        if grep -qE " [TtDdBbRr] ${_sym}(\$|\.)" /proc/kallsyms 2>/dev/null; then
          echo "  $_sym: yes"
        else
          echo "  $_sym: no"
        fi
      done
    else
      echo "(不可读 /proc/kallsyms)"
    fi
    echo "--- /proc/modules (head 40) ---"
    head -n 40 /proc/modules 2>/dev/null || echo "(unavailable)"
    echo '```'
    echo ""
    echo "## 5. 黑匣子实时日志 (rs_trace.log)"
    echo '```text'
    [ -s "$TRACE_LOG" ] && tail -n 180 "$TRACE_LOG" 2>/dev/null || echo "(暂无)"
    echo '```'
    echo ""
    echo "## 6. 软重启日志 / 阶段日志 / dmesg / logcat"
    echo '```text'
    echo "--- last_inject.log ---"
    [ -s "$REBOOT_LOG" ] && cat "$REBOOT_LOG" 2>/dev/null || echo "(暂无)"
    if [ -s "$MON_LOG" ]; then
      echo "--- stage.log ---"
      tail -n 40 "$MON_LOG" 2>/dev/null
    fi
    if [ -s "$SU_LOG" ]; then
      echo "--- sud.log ---"
      tail -n 30 "$SU_LOG" 2>/dev/null
    fi
    echo "--- dmesg (rz_sepolicy/rs_vfs/panic/avc) ---"
    dmesg 2>/dev/null | grep -E 'rz_sepolicy|rs_vfs|Kernel panic|Attempted to kill init|Internal error|Unknown symbol|hooks_defend' | tail -n 35
    echo "--- logcat (zygisk/nya/rs_core) ---"
    logcat -d 2>/dev/null | grep -ivE 'AccessibilityWindowManager|ContextAware|Typeface|Font' | grep -iE 'zygisk|nyazygisk|sys_bridge|rs_core' | tail -n 40
    echo '```'
    ;;

  soft_reboot)
    escape_cgroup "$$"
    AUTO_SCRIPTS="1"; [ "$ARG2" = "0" ] && AUTO_SCRIPTS="0"
    WANT_MODE="${ARG3:-agent}"
    VFS_MODE="${ARG4:-vfs}"
    SE_MODE="${ARG5:-none}"
    XP_HIDE="${ARG6:-0}"
    SKIP_NYA=$(read_skip_nya_flag)
    SKIP_SE=$(read_skip_sepolicy_flag)
    SKIP_VFS=$(read_skip_vfs_flag)
    trace_log "[START] cmd=soft_reboot mode=$WANT_MODE vfs=$VFS_MODE se=$SE_MODE xp_hide=$XP_HIDE auto_scripts=$AUTO_SCRIPTS skip_nya=$SKIP_NYA skip_se=$SKIP_SE skip_vfs=$SKIP_VFS" sync

    apply_sepolicy_if_needed || exit $?
    install_shims
    apply_vfs_if_needed "$VFS_MODE" "$SE_MODE" "$XP_HIDE" || exit $?
    OLD_Z64=$(get_pid1_zygote64)
    [ -n "$OLD_Z64" ] || { echo "ERR: 未找到 zygote64"; exit 2; }
    : > "$REBOOT_LOG"
    echo "[$(date)] soft_reboot preflight OLD_Z64=$OLD_Z64 want=$WANT_MODE auto_scripts=$AUTO_SCRIPTS xp_hide=$XP_HIDE" >> "$REBOOT_LOG"

    if [ "$SKIP_NYA" = "1" ]; then
      stop_existing_nya
      MPID=""; BRIDGE=$(get_pid1_bridge); TRACER=$(get_tracer)
      echo "[$(date)] skip_nya=1: skipping NyaZygisk monitor (bridge=$BRIDGE tracer=$TRACER)" >> "$REBOOT_LOG"
    else
      _need_restart_mon=1
      _cur_mpid=$(find_procs_by_exe zygiskd64 1 | head -n 1)
      _cur_cfg="agent"
      [ -f "$WORKDIR/config.prop" ] && grep -q '^init_agent=0' "$WORKDIR/config.prop" 2>/dev/null && _cur_cfg="ptrace"
      _cur_tr=$(get_tracer)
      if [ -n "$_cur_mpid" ] && [ "$_cur_cfg" = "$WANT_MODE" ]; then
        if [ "$WANT_MODE" = "agent" ] && [ -n "$_cur_tr" ] && [ "$_cur_tr" != "0" ]; then
          _need_restart_mon=1
        elif [ "$WANT_MODE" = "ptrace" ] && [ "$_cur_tr" != "$_cur_mpid" ]; then
          _need_restart_mon=1
        else
          _mexe=$(readlink "/proc/$_cur_mpid/exe" 2>/dev/null || echo "")
          case "$_mexe" in
            *" (deleted)") ;;
            *)
              if cmp -s "$PAYLOAD/nyazygisk/bin/zygiskd64" "$MODDIR/bin/zygiskd64" 2>/dev/null && \
                 cmp -s "$PAYLOAD/nyazygisk/bin/zygisk-ptrace64" "$MODDIR/bin/zygisk-ptrace64" 2>/dev/null && \
                 cmp -s "$PAYLOAD/nyazygisk/lib64/libzygisk.so" "$MODDIR/lib64/libzygisk.so" 2>/dev/null; then
                _need_restart_mon=0
              fi
              ;;
          esac
        fi
      fi

      if [ "$_need_restart_mon" = "0" ]; then
        MPID="$_cur_mpid"
        BRIDGE=$(get_pid1_bridge)
        TRACER=$(get_tracer)
        _rmdom=$(cat "/proc/$MPID/attr/current" 2>/dev/null | tr -d '\000\015\n')
        echo "[$(date)] reusing healthy monitor MPID=$MPID mode=$WANT_MODE dom=${_rmdom:-?}" >> "$REBOOT_LOG"
        trace_log "[PROBE] reuse_mon MPID=$MPID dom=${_rmdom:-?} cfg=$_cur_cfg bridge=$BRIDGE tracer=$TRACER" sync
        if [ "$_rmdom" != "u:r:rs_core:s0" ]; then
          probe_rs_core_transition
          trace_log "[ERR] abort soft_reboot($WANT_MODE): monitor dom=${_rmdom:-?} != u:r:rs_core:s0" sync
          echo "ERR: 现有 monitor 运行于 ${_rmdom:-?}（非 u:r:rs_core:s0），已阻止软重启以避免黑屏。"
          exit 8
        fi
      else
        if ! can_enter_core; then
          probe_rs_core_transition
          trace_log "[ERR] abort soft_reboot($WANT_MODE): cannot enter u:r:rs_core:s0" sync
          echo "ERR: 当前环境无法切入 u:r:rs_core:s0 域，已阻止软重启以避免黑屏。请导出诊断报告反馈。"
          exit 8
        fi
        stop_existing_nya
        sync_nya_core_files "$WANT_MODE" || exit $?
        if ! start_nya_monitor_sync "$WANT_MODE"; then
          echo "[$(date)] ERR: 重拉 NyaZygisk monitor 失败 (MPID=$MPID bridge=$BRIDGE tracer=$TRACER stage_rc=${_stage_rc:-?})" >> "$REBOOT_LOG"
          cat "$MON_LOG" >> "$REBOOT_LOG" 2>/dev/null || true
          echo "ERR: 重拉 NyaZygisk monitor 失败 (mode=$WANT_MODE MPID=$MPID bridge=$BRIDGE tracer=$TRACER)"
          cat "$MON_LOG" 2>/dev/null
          exit 6
        fi
      fi
    fi

    MDOM=""
    [ -n "$MPID" ] && MDOM=$(cat "/proc/$MPID/attr/current" 2>/dev/null | tr -d '\0\n')
    echo "[$(date)] monitor ready MPID=$MPID dom=$MDOM bridge=$BRIDGE tracer=$TRACER" >> "$REBOOT_LOG"

    : > "$LOADED_STAMP"
    for d in "$MODROOT"/*; do
      [ -d "$d" ] || continue
      id=$(basename "$d"); case "$id" in .*|rezygisk|zygisksu) continue ;; esac
      [ -f "$d/disable" ] && continue
      { [ -d "$d/zygisk" ] || [ -f "$d/zn_modules.txt" ]; } && printf '%s\n' "$id" >> "$LOADED_STAMP"
    done

    if [ "$AUTO_SCRIPTS" = "1" ]; then
      for d in "$MODROOT"/*; do
        [ -d "$d" ] || continue
        id=$(basename "$d"); case "$id" in .*|rezygisk|zygisksu) continue ;; esac
        [ -f "$d/disable" ] && continue
        if [ -f "$d/post-fs-data.sh" ]; then
          echo "[$(date)] post-fs-data.sh: $id" >> "$REBOOT_LOG"
          (cd "$d" && MODDIR="$d" PATH="$RS_BIN_DIR:$PAYLOAD/shims:$PATH" run_mod_sh "$d/post-fs-data.sh") >> "$PAYLOAD/svc_${id}.log" 2>&1 || true
        fi
      done
      if [ -x "$PAYLOAD/shims/resetprop" ]; then
        for d in "$MODROOT"/*; do
          [ -d "$d" ] || continue
          id=$(basename "$d"); case "$id" in .*|rezygisk|zygisksu) continue ;; esac
          [ -f "$d/disable" ] && continue
          if [ -f "$d/system.prop" ]; then
            echo "[$(date)] system.prop: $id" >> "$REBOOT_LOG"
            while IFS= read -r _pline || [ -n "$_pline" ]; do
              _pline=$(printf '%s' "$_pline" | tr -d '\r' | sed 's/^[[:space:]]*//')
              case "$_pline" in ""|\#*) continue ;; esac
              case "$_pline" in *=*) ;; *) continue ;; esac
              _pk=$(printf '%s' "${_pline%%=*}" | sed 's/[[:space:]]*$//')
              _pv=$(printf '%s' "${_pline#*=}" | sed 's/^[[:space:]]*//')
              [ -n "$_pk" ] && "$PAYLOAD/shims/resetprop" -n "$_pk" "$_pv" >> "$REBOOT_LOG" 2>&1 || true
            done < "$d/system.prop"
          fi
        done
      fi
    fi

    D2O_REPLACED=0
    if [ "$XP_HIDE" = "1" ] && lsmod 2>/dev/null | grep -q '^rs_vfs ' && grep -q '/apex/com.android.art/bin/dex2oat' "$VFS_RULES" 2>/dev/null; then
      D2O_REPLACED=1
    fi

    printf '#!/system/bin/sh\nPAYLOAD="%s"\nRS_BIN_DIR="%s"\nTRACE_LOG="%s"\nTRACE_EN_FILE="%s"\nOLD_Z64="%s"\nMON_PID="%s"\nWANT_MODE="%s"\nAUTO_SCRIPTS="%s"\nXP_HIDE="%s"\nD2O_REPLACED="%s"\nSKIP_NYA="%s"\n' \
      "$PAYLOAD" "$RS_BIN_DIR" "$TRACE_LOG" "$TRACE_EN_FILE" "$OLD_Z64" "$MPID" "$WANT_MODE" "$AUTO_SCRIPTS" "$XP_HIDE" "$D2O_REPLACED" "$SKIP_NYA" > "$SOFT_REBOOT_SH"
    cat >> "$SOFT_REBOOT_SH" <<'EOS'
unset LD_PRELOAD LD_LIBRARY_PATH
export PATH="$RS_BIN_DIR:$PAYLOAD/shims:/system/bin:/system/xbin:/vendor/bin:$PATH"
MODROOT="/data/adb/modules"
MODDIR="$MODROOT/zygisksu"
VFS_RULES="$PAYLOAD/vfs.rules"
LOG="$PAYLOAD/last_inject.log"

escape_cgroup() {
  _pid="${1:-$$}"
  if [ -w /sys/fs/cgroup/cgroup.procs ]; then
    printf '%s\n' "$_pid" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
  fi
  if grep -Eq 'uid_[1-9][0-9]*' "/proc/$_pid/cgroup" 2>/dev/null; then
    [ -w /sys/fs/cgroup/uid_0/cgroup.procs ] && printf '%s\n' "$_pid" > /sys/fs/cgroup/uid_0/cgroup.procs 2>/dev/null || true
  fi
  for _cgf in /acct/cgroup.procs /acct/uid_0/tasks /dev/cpuset/cgroup.procs /dev/memcg/cgroup.procs /dev/blkio/cgroup.procs /dev/stune/cgroup.procs; do
    [ -w "$_cgf" ] && printf '%s\n' "$_pid" > "$_cgf" 2>/dev/null || true
  done
}
escape_cgroup "$$"

can_run_in_core() {
  [ -x /system/bin/runcon ] || return 1
  _cr_cur=$(/system/bin/runcon u:r:rs_core:s0 /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null' 2>/dev/null | tr -d '\000\015\n')
  [ "$_cr_cur" = "u:r:rs_core:s0" ]
}

can_dyn_in_core() {
  _cd_cur=$( (print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current 2>/dev/null || exit 1; exec /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null') 2>/dev/null | tr -d '\000\015\n' )
  [ "$_cd_cur" = "u:r:rs_core:s0" ]
}

run_core() {
  if can_run_in_core; then
    /system/bin/runcon u:r:rs_core:s0 "$@"
  elif can_dyn_in_core; then
    (print -rn -- 'u:r:rs_core:s0' > /proc/self/attr/current 2>/dev/null && exec "$@")
  else
    "$@"
  fi
}

run_ns() {
  if [ -x /system/bin/nsenter ]; then
    /system/bin/nsenter "$@"
  elif [ -x "$PAYLOAD/bin/busybox" ]; then
    "$PAYLOAD/bin/busybox" nsenter "$@"
  fi
}

umount_dex2oat_ns() {
  _tpid="$1"
  [ -n "$_tpid" ] || return 0
  run_ns -t "$_tpid" -m /system/bin/umount /apex/com.android.art/bin/dex2oat32 >/dev/null 2>&1 || true
  run_ns -t "$_tpid" -m /system/bin/umount /apex/com.android.art/bin/dex2oat64 >/dev/null 2>&1 || true
}

get_pid1_zygote64() {
  for _zp in $(pidof zygote64 2>/dev/null); do
    _zpp=$(awk '/^PPid:/{print $2}' "/proc/$_zp/status" 2>/dev/null)
    if [ "$_zpp" = "1" ]; then
      printf '%s\n' "$_zp"
      return 0
    fi
  done
  pidof zygote64 2>/dev/null | awk '{print $1}'
}

sleep 0.2
[ "$D2O_REPLACED" = "1" ] && umount_dex2oat_ns 1
sync

s_trace_nosync() {
  [ "$(cat "$TRACE_EN_FILE" 2>/dev/null | tr -cd '01')" != "0" ] || return 0
  _tb=$(cut -c1-8 /proc/sys/kernel/random/boot_id 2>/dev/null)
  _tm=$(printf '%s' "$1" | tr '\r\n\t' '   ' | cut -c1-240)
  printf '[%s] [boot=%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null)" "${_tb:-?}" "$_tm" >> "$TRACE_LOG" 2>/dev/null || true
  chmod 0600 "$TRACE_LOG" 2>/dev/null || true
}
s_trace_sync() {
  if [ -x /system/bin/fsync ]; then /system/bin/fsync "$TRACE_LOG" 2>/dev/null || sync; else sync; fi
}
s_dump_probe() {
  _tag="$1"
  _p1s=$(awk '/^State:/{print $2}' /proc/1/status 2>/dev/null)
  _p1t=$(awk '/^TracerPid:/{print $2}' /proc/1/status 2>/dev/null)
  _p1w=$(cat /proc/1/wchan 2>/dev/null | tr -d '\000\015\n')
  _zsvc=$(getprop init.svc.zygote 2>/dev/null)
  _zall=$(pidof zygote zygote64 webview_zygote 2>/dev/null | tr '\n' ' ')
  _ms=$(awk '/^State:/{print $2}' "/proc/${MON_PID:-0}/status" 2>/dev/null)
  _mt=$(awk '/^TracerPid:/{print $2}' "/proc/${MON_PID:-0}/status" 2>/dev/null)
  _mw=$(cat "/proc/${MON_PID:-0}/wchan" 2>/dev/null | tr -d '\000\015\n')
  _md=$(cat "/proc/${MON_PID:-0}/attr/current" 2>/dev/null | tr -d '\000\015\n')
  s_trace_nosync "[PROBE:$_tag] p1(st=${_p1s:-?} tr=${_p1t:-?} w=${_p1w:-?}) zsvc=${_zsvc:-?} zpids=${_zall:-none} mon(pid=${MON_PID:-?} st=${_ms:-dead} tr=${_mt:-?} w=${_mw:-?} dom=${_md:-?})"
  if [ "$_tag" != "pre_kill" ]; then
    _vfsst=$(cat /sys/module/rs_vfs/parameters/stats 2>/dev/null | tr -d '\r\n')
    [ -n "$_vfsst" ] && s_trace_nosync "[PROBE:$_tag] vfs_stats $_vfsst"
    /system/bin/ls -lZ /system/bin/app_process* 2>&1 | while IFS= read -r _al; do
      [ -n "$_al" ] && s_trace_nosync "[PROBE:$_tag] app_proc=$_al"
    done
    for _xp in $(ls -l /proc/[0-9]*/exe 2>/dev/null | awk '/zygisk/{p=$0; sub(/.*\/proc\//,"",p); sub(/\/exe.*/,"",p); print p}'); do
      _xst=$(awk '/^State:/{print $2}' "/proc/$_xp/status" 2>/dev/null)
      _xpp=$(awk '/^PPid:/{print $2}' "/proc/$_xp/status" 2>/dev/null)
      _xdm=$(cat "/proc/$_xp/attr/current" 2>/dev/null | tr -d '\000\015\n')
      _xwc=$(cat "/proc/$_xp/wchan" 2>/dev/null | tr -d '\000\015\n')
      _xcap=$(awk '/^CapEff:/{print $2}' "/proc/$_xp/status" 2>/dev/null)
      _xnnp=$(awk '/^NoNewPrivs:/{print $2}' "/proc/$_xp/status" 2>/dev/null)
      s_trace_nosync "[PROBE:$_tag] zproc pid=$_xp ppid=${_xpp:-?} st=${_xst:-?} dom=${_xdm:-?} cap=${_xcap:-?} nnp=${_xnnp:-?} w=${_xwc:-?}"
    done
    dmesg 2>/dev/null | grep -vE 'hal_health_default|device_identifiers|BootAnimation|vendor_mtk_gpu_aisr_prop' | grep -E 'avc:[ ]+denied|cannot execv|ctl\.restart|property_service|Unable to set property|zygote|app_process|rz_sepolicy|rs_vfs|SIGSEGV|SIGABRT|ptrace|untracked pid' | tail -n 20 | while IFS= read -r _dl; do
      [ -n "$_dl" ] && s_trace_nosync "[DMESG:$_tag] $_dl"
    done
    _nzls=$(/system/bin/ls -la /data/system_de/0/.nz 2>&1 | tr '\r\n' '; ' | cut -c1-240)
    s_trace_nosync "[PROBE:$_tag] nz_dir=$_nzls"
    _p1m=$(grep -E 'sys_bridge|\.nz' /proc/1/maps 2>/dev/null | head -n 3 | tr '\r\n' '; ' | cut -c1-220)
    s_trace_nosync "[PROBE:$_tag] p1_maps=${_p1m:-none}"
    if [ -n "${NEW_Z64:-}" ] && [ -r "/proc/$NEW_Z64/maps" ]; then
      _zm=$(grep -E 'zygisk|\.nz|sys_bridge' "/proc/$NEW_Z64/maps" 2>/dev/null | head -n 4 | tr '\r\n' '; ' | cut -c1-220)
      s_trace_nosync "[PROBE:$_tag] z64_maps=${_zm:-none}"
    fi
    if [ -s "$PAYLOAD/.early_nya.log" ]; then
      while IFS= read -r _el; do
        [ -n "$_el" ] && s_trace_nosync "[EARLY:$_tag] $_el"
      done < "$PAYLOAD/.early_nya.log"
    fi
    logcat -b main,system,crash -d 2>/dev/null | grep -vE 'ZygoteInit\.main|Forked child process|process_name_ptr|Priority USAP|ActivityManager|ApplicationLoaders|hal_health_default|device_identifiers|BootAnimation|vendor_mtk_gpu_aisr_prop' | grep -iE 'zygisk|nyazygisk|sys_bridge|rs_core|app_process|zygote_secondary|cannot execv|fatal|sigsegv|sigabrt|linker' | tail -n 25 | while IFS= read -r _ll; do
      [ -n "$_ll" ] && s_trace_nosync "[LOG:$_tag] $_ll"
    done
  fi
  s_trace_sync
}
s_trace_nosync "[START] soft_reboot ctl.restart zygote OLD_Z64=$OLD_Z64"
s_dump_probe "pre_kill"
_sr_ctx=$(run_core /system/bin/sh -c 'cat /proc/self/attr/current 2>/dev/null' 2>/dev/null | tr -d '\000\015\n')
_sr_out=$(run_core /system/bin/setprop ctl.restart zygote 2>&1)
_sr_rc=$?
_sr_out_clean=$(printf '%s' "$_sr_out" | tr '\r\n\t' '   ' | cut -c1-160)
s_trace_nosync "[PROBE] ctl_restart ctx=${_sr_ctx:-?} rc=$_sr_rc out=[$_sr_out_clean]"
s_trace_sync
echo "[$(date)] ctl.restart zygote ctx=${_sr_ctx:-?} rc=$_sr_rc out=[$_sr_out_clean]" >> "$LOG"
_wi=0; _gone=0
if [ "$_sr_rc" -eq 0 ]; then
  while [ "$_wi" -lt 60 ]; do
    if ! kill -0 "$OLD_Z64" 2>/dev/null; then
      _gone=1
      break
    fi
    sleep 0.1
    _wi=$((_wi + 1))
  done
fi
if [ "$_sr_rc" -ne 0 ] || [ "$_gone" = "0" ]; then
  echo "[$(date)] ERR: ctl.restart zygote failed/timeout rc=$_sr_rc gone=$_gone ctx=${_sr_ctx:-?} out=[$_sr_out_clean]" >> "$LOG"
  s_trace_nosync "[ERR] ctl.restart zygote failed/timeout rc=$_sr_rc gone=$_gone"
  s_dump_probe "ctl_fail"
  exit 1
fi

NEW_Z64=""
_wi=0
while [ "$_wi" -lt 50 ]; do
  _cand=$(get_pid1_zygote64)
  if [ -n "$_cand" ] && [ "$_cand" != "$OLD_Z64" ]; then
    NEW_Z64="$_cand"
    break
  fi
  sleep 0.2
  _wi=$((_wi + 1))
done
echo "[$(date)] new zygote64 NEW_Z64=${NEW_Z64:-none} (old=$OLD_Z64)" >> "$LOG"
rm -f "$PAYLOAD/.early_nya.log"
if [ -z "$NEW_Z64" ]; then
  s_dump_probe "no_new_z64"
else
  s_trace_nosync "[OK] new zygote64 NEW_Z64=$NEW_Z64 (old=$OLD_Z64)"
  s_trace_sync
  sleep 2
  logcat -b main,system,crash -d 2>/dev/null | grep -vE 'ZygoteInit\.main|Forked child process|process_name_ptr|Priority USAP|ActivityManager|ApplicationLoaders' | grep -iE 'zygisk|nyazygisk|sys_bridge|rs_core|fatal|sigsegv|sigabrt' | tail -n 25 > "$PAYLOAD/.early_nya.log" 2>/dev/null || true
fi

_xp_dir=""
for _xd in "$MODROOT"/*; do
  [ -d "$_xd" ] || continue
  _xid=$(basename "$_xd")
  case "$_xid" in .*|rezygisk|zygisksu) continue ;; esac
  [ -f "$_xd/disable" ] && continue
  if [ -f "$_xd/bin/dex2oat32" ] || [ -f "$_xd/bin/dex2oat64" ]; then
    _xp_dir="$_xd"
    break
  fi
done

for _dd in "$MODROOT"/*; do
  [ -d "$_dd" ] || continue
  _did=$(basename "$_dd")
  case "$_did" in .*|rezygisk|zygisksu) continue ;; esac
  [ -f "$_dd/disable" ] || continue
  for _dp in $(ps -eo pid,args 2>/dev/null | awk -v self="$$" -v pat="$_dd/" '$1 != self && $2 !~ /(^|\/)(awk|grep)$/ && index($0, pat) > 0 { print $1 }'); do
    kill -TERM "$_dp" 2>/dev/null || true
  done
done
sleep 0.2
for _dd in "$MODROOT"/*; do
  [ -d "$_dd" ] || continue
  _did=$(basename "$_dd")
  case "$_did" in .*|rezygisk|zygisksu) continue ;; esac
  [ -f "$_dd/disable" ] || continue
  for _dp in $(ps -eo pid,args 2>/dev/null | awk -v self="$$" -v pat="$_dd/" '$1 != self && $2 !~ /(^|\/)(awk|grep)$/ && index($0, pat) > 0 { print $1 }'); do
    kill -KILL "$_dp" 2>/dev/null || true
  done
done

if [ "$AUTO_SCRIPTS" = "1" ]; then
  if [ -n "$_xp_dir" ] && [ -f "$_xp_dir/service.sh" ]; then
    for vp in $(ps -eo pid,args 2>/dev/null | awk -v self="$$" '$1 != self && $2 !~ /(^|\/)?(sh|awk|grep|cat|logcat|tail|head)$/ && $0 !~ /manager/ && $0 ~ /(^|[ \/.=])(vectord|lspd)($|[ ])/ {print $1}'); do
      kill -TERM "$vp" 2>/dev/null || true
    done
    sleep 0.3
    for vp in $(ps -eo pid,args 2>/dev/null | awk -v self="$$" '$1 != self && $2 !~ /(^|\/)?(sh|awk|grep|cat|logcat|tail|head)$/ && $0 !~ /manager/ && $0 ~ /(^|[ \/.=])(vectord|lspd)($|[ ])/ {print $1}'); do
      kill -KILL "$vp" 2>/dev/null || true
    done
    sleep 0.8
  else
    sleep 1.0
  fi
  for d in "$MODROOT"/*; do
    [ -d "$d" ] || continue
    id=$(basename "$d"); case "$id" in .*|rezygisk|zygisksu) continue ;; esac
    [ -f "$d/disable" ] && continue
    if [ -f "$d/service.sh" ]; then
      echo "[$(date)] service.sh: $id" >> "$LOG"
      : > "$PAYLOAD/svc_${id}.log"
      if [ -x "$PAYLOAD/bin/busybox" ]; then
        if can_run_in_core; then
          (cd "$d" && ASH_STANDALONE=0 MODDIR="$d" setsid /system/bin/runcon u:r:rs_core:s0 "$PAYLOAD/bin/busybox" sh "$d/service.sh" </dev/null >>"$PAYLOAD/svc_${id}.log" 2>&1 &)
        else
          (cd "$d" && ASH_STANDALONE=0 MODDIR="$d" setsid "$PAYLOAD/bin/busybox" sh "$d/service.sh" </dev/null >>"$PAYLOAD/svc_${id}.log" 2>&1 &)
        fi
      elif can_run_in_core; then
        (cd "$d" && MODDIR="$d" setsid /system/bin/runcon u:r:rs_core:s0 /system/bin/sh "$d/service.sh" </dev/null >>"$PAYLOAD/svc_${id}.log" 2>&1 &)
      else
        (cd "$d" && MODDIR="$d" setsid /system/bin/sh "$d/service.sh" </dev/null >>"$PAYLOAD/svc_${id}.log" 2>&1 &)
      fi
    fi
  done
fi

if [ "$AUTO_SCRIPTS" = "1" ] && [ "$D2O_REPLACED" = "1" ]; then
  _expect=0
  [ -n "$_xp_dir" ] && [ -f "$_xp_dir/bin/dex2oat32" ] && _expect=$((_expect + 1))
  [ -n "$_xp_dir" ] && [ -f "$_xp_dir/bin/dex2oat64" ] && _expect=$((_expect + 1))
  _w=0; _cur=0
  while [ "$_w" -lt 25 ]; do
    _cur=$(grep -c '/apex/com.android.art/bin/dex2oat' /proc/1/mountinfo 2>/dev/null || true)
    [ -z "$_cur" ] && _cur=0
    [ "$_expect" -gt 0 ] && [ "$_cur" -ge "$_expect" ] 2>/dev/null && break
    sleep 0.2
    _w=$((_w + 1))
  done
  [ "$_cur" -gt 0 ] 2>/dev/null && sleep 0.2
  umount_dex2oat_ns 1
  for _zp in $(pidof zygote zygote64 webview_zygote usap64 usap32 artd installd 2>/dev/null); do
    umount_dex2oat_ns "$_zp"
  done
  echo "[$(date)] dex2oat umounted (PID1_left=$(grep -c '/apex/com.android.art/bin/dex2oat' /proc/1/mountinfo 2>/dev/null || true))" >> "$LOG"
fi

sleep 4
Z64=$(get_pid1_zygote64)
Z64_INJ=0
[ -n "$Z64" ] && grep -qE 'libzygisk\.so|\.nz/lib64' "/proc/$Z64/maps" 2>/dev/null && Z64_INJ=1
echo "[$(date)] t+6s Z64=$Z64 INJ=$Z64_INJ $(grep '^description=' "$MODDIR/module.prop" 2>/dev/null)" >> "$LOG"
sync
sleep 9
Z64=$(get_pid1_zygote64)
Z64_INJ=0
[ -n "$Z64" ] && grep -qE 'libzygisk\.so|\.nz/lib64' "/proc/$Z64/maps" 2>/dev/null && Z64_INJ=1
_se_st=$(od -An -tu4 -N16 /sys/fs/selinux/status 2>/dev/null | tr '\n' ' ' | awk '{$1=$1;print}')
echo "[$(date)] t+15s Z64=$Z64 INJ=$Z64_INJ SE=$_se_st $(grep '^description=' "$MODDIR/module.prop" 2>/dev/null)" >> "$LOG"
if [ "${SKIP_NYA:-0}" = "1" ]; then
  if [ -n "$Z64" ]; then
    s_trace_nosync "[OK] soft_reboot(skip_nya=1) t+15s Z64=$Z64 SE=$_se_st"
    s_trace_sync
  else
    s_trace_nosync "[ERR] soft_reboot(skip_nya=1) t+15s Z64=none SE=$_se_st"
    s_dump_probe "t15_fail"
  fi
elif [ "$Z64_INJ" = "1" ]; then
  s_trace_nosync "[OK] soft_reboot t+15s Z64=$Z64 INJ=$Z64_INJ SE=$_se_st"
  s_trace_sync
else
  s_trace_nosync "[ERR] soft_reboot t+15s Z64=${Z64:-none} INJ=$Z64_INJ SE=$_se_st"
  s_dump_probe "t15_fail"
fi
if [ "$Z64_INJ" != "1" ]; then
  [ "$WANT_MODE" = "agent" ] && echo "[HINT] INJ=0: 若当前为 Agent 模式，建议到设置页切换为 Ptrace 模式后重试软重启" >> "$LOG"
  echo "--- stage.log ---" >> "$LOG"
  tail -n 30 "$PAYLOAD/stage.log" >> "$LOG" 2>/dev/null || true
  echo "--- logcat ---" >> "$LOG"
  logcat -d 2>/dev/null | grep -iE 'zygisk|nyazygisk|sys_bridge|rs_core' | tail -n 30 >> "$LOG" 2>/dev/null || true
fi
sync
EOS
    chmod 0755 "$SOFT_REBOOT_SH"
    setsid /system/bin/sh "$SOFT_REBOOT_SH" </dev/null >/dev/null 2>&1 &
    echo "OK: 软重启已触发 (monitor=$MPID, old_z64=$OLD_Z64)"
    ;;

  su_status)
    _dpid=$(get_su_daemon_pid)
    _kready=0; [ -f /sys/module/rs_vfs/parameters/su_uids ] && _kready=1
    _kuids=""; [ "$_kready" = "1" ] && _kuids=$(cat /sys/module/rs_vfs/parameters/su_uids 2>/dev/null | tr -d ' \r\n')
    _auids=$(read_su_allow_csv)
    echo "SU_DAEMON_PID=$_dpid"
    echo "SU_KERNEL_READY=$_kready"
    echo "SU_ALLOW_UIDS=$_auids"
    echo "SU_KERNEL_UIDS=$_kuids"
    ;;

  su_set_uids)
    escape_cgroup "$$"
    _csv=$(write_su_allow_file "$ARG2")
    _se_mode="${ARG3:-$(read_se_mode_cfg)}"
    if [ -n "$_csv" ]; then
      su_ensure_runtime "$_se_mode" || exit $?
    else
      su_cleanup_runtime
    fi
    echo "OK: $_csv"
    ;;

  list_modules)
    [ -d "$MODROOT" ] || exit 0
    for d in "$MODROOT"/*; do
      [ -d "$d" ] || continue
      id=$(basename "$d"); case "$id" in .*) continue ;; esac
      name="$id"; ver=""; author=""; desc=""
      if [ -f "$d/module.prop" ]; then
        n=$(grep '^name=' "$d/module.prop" | head -n1 | cut -d= -f2-); [ -n "$n" ] && name=$(clean_val "$n")
        ver=$(clean_val "$(grep '^version=' "$d/module.prop" | head -n1 | cut -d= -f2-)")
        author=$(clean_val "$(grep '^author=' "$d/module.prop" | head -n1 | cut -d= -f2-)")
        desc=$(clean_val "$(grep '^description=' "$d/module.prop" | head -n1 | cut -d= -f2-)")
      fi
      en=1; [ -f "$d/disable" ] && en=0
      hz=0; { [ -d "$d/zygisk" ] || [ -f "$d/zn_modules.txt" ]; } && hz=1
      hw=0; [ -f "$d/webroot/index.html" ] && hw=1
      ha=0; [ -f "$d/action.sh" ] && ha=1
      hs=0; { [ -d "$d/system" ] || [ -d "$d/vendor" ] || [ -d "$d/product" ] || [ -d "$d/system_ext" ] || [ -d "$d/odm" ]; } && hs=1
      hsp=0; [ -f "$d/sepolicy.rule" ] && hsp=1
      hsh=0; { [ -f "$d/post-fs-data.sh" ] || [ -f "$d/service.sh" ]; } && hsh=1
      hm=0; [ -f "$d/manager.apk" ] && hm=1
      hsvc=0; [ -f "$d/service.sh" ] && hsvc=1
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$id" "$name" "$ver" "$author" "$desc" "$en" "$hz" "$hw" "$ha" "$hs" "$hsp" "$hsh" "$hm" "$hsvc"
    done
    ;;

  install_module)
    ID="$ARG2"; TAR_FILE="$PAYLOAD/mod_install.tar"
    valid_mod_id "$ID" || { echo "ERR: 非法模块 ID: $ID"; rm -f "$TAR_FILE"; exit 1; }
    [ -f "$TAR_FILE" ] || { echo "ERR: 找不到安装载荷"; exit 2; }
    install_shims
    UNPACK="$PAYLOAD/mod_unpack_$ID"; STAGE="/data/adb/modules_update/$ID"; DEST="$MODROOT/$ID"
    rm -rf "$UNPACK" "$STAGE" "$PAYLOAD/install.pid"
    mkdir -p "$UNPACK" "/data/adb/modules_update" "$STAGE" || { rm -f "$TAR_FILE"; exit 3; }
    tar -xf "$TAR_FILE" -C "$UNPACK" 2>&1 || { echo "ERR: 解压载荷失败"; rm -rf "$UNPACK" "$STAGE" "$TAR_FILE"; exit 4; }
    rm -f "$TAR_FILE"
    [ -f "$UNPACK/module.prop" ] || { echo "ERR: 缺少 module.prop"; rm -rf "$UNPACK" "$STAGE"; exit 5; }

    RAN_CUSTOMIZE=0
    if [ -f "$UNPACK/customize.sh" ]; then
      RAN_CUSTOMIZE=1
      CUST_TMP="$PAYLOAD/mod_tmp_$ID"; rm -rf "$CUST_TMP"; mkdir -p "$CUST_TMP"
      cp -f "$UNPACK/module.prop" "$CUST_TMP/module.prop"
      printf '\120\113\005\006\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000\000' > "$PAYLOAD/dummy.zip"
      chmod 0644 "$PAYLOAD/dummy.zip" 2>/dev/null || true

      if ! grep -Eq '^[[:space:]]*SKIPUNZIP=1' "$UNPACK/customize.sh"; then
        for item in "$UNPACK"/*; do
          [ -e "$item" ] || [ -L "$item" ] || continue
          b=$(basename "$item")
          [ "$b" = "META-INF" ] && continue
          cp -af "$item" "$STAGE/"
        done
      fi

      API_NUM=$(getprop ro.build.version.sdk)
      cat > "$CUST_TMP/env.sh" <<ENVEOF
export PATH="$PAYLOAD/shims:/system/bin:/system/xbin:/vendor/bin:\$PATH"
export BOOTMODE=true MAGISK_VER="28.0" MAGISK_VER_CODE=28000 KSU="" APATCH=""
export API="$API_NUM" ARCH="arm64" IS64BIT=true
export MODID="$ID" NVBASE="/data/adb"
export MODPATH="$STAGE" TMPDIR="$CUST_TMP"
export ZIPFILE="$PAYLOAD/dummy.zip" UNPACK_DIR="$UNPACK" OUTFD=1
export REPLACE="" REMOVE="" ASH_STANDALONE=0
RS_PAYLOAD_DIR="$PAYLOAD"
ENVEOF

      cat > "$CUST_TMP/run_cust.sh" <<'RCUST'
. "$1"
echo "$$" > "$RS_PAYLOAD_DIR/install.pid"
ui_print() { printf '%s\n' "$*"; }
abort() { printf 'ABORT: %s\n' "$*"; exit 1; }
mktouch() { mkdir -p "$(dirname "$1")"; touch "$1"; [ -n "${2:-}" ] && chmod "$2" "$1"; }
grep_prop() {
  REGEX="s/^$1=//p"
  shift
  if [ $# -eq 0 ]; then
    cat /system/build.prop 2>/dev/null | tr -d '\r' | sed -n "$REGEX" | head -n 1
  else
    cat "$@" 2>/dev/null | tr -d '\r' | sed -n "$REGEX" | head -n 1
  fi
}
set_perm() { chown "$2:$3" "$1" 2>/dev/null || true; chmod "$4" "$1" 2>/dev/null || true; [ -n "${5:-}" ] && chcon "$5" "$1" 2>/dev/null || true; }
set_perm_recursive() { chown -R "$2:$3" "$1" 2>/dev/null || true; find "$1" -type d -exec chmod "$4" {} + 2>/dev/null || true; find "$1" -type f -exec chmod "$5" {} + 2>/dev/null || true; [ -n "${6:-}" ] && chcon -R "$6" "$1" 2>/dev/null || true; }
sha256sum() {
  _c_mode=0; _c_file=""
  for _a in "$@"; do
    case "$_a" in
      -c|--check) _c_mode=1 ;;
      -) _c_file="" ;;
      -*) ;;
      *) [ "$_c_mode" = "1" ] && _c_file="$_a" ;;
    esac
  done
  if [ "$_c_mode" = "1" ]; then
    _check_stream() {
      _rc=0
      while IFS= read -r _eh _ef || [ -n "$_eh" ]; do
        [ -z "$_eh" ] && continue
        case "$_eh" in \#*) continue ;; esac
        _ef="${_ef#\*}"
        [ -n "$_ef" ] || continue
        _gh=$(/system/bin/sha256sum "$_ef" 2>/dev/null | awk '{print $1}')
        [ "$_gh" = "$_eh" ] || { _rc=1; break; }
      done
      return $_rc
    }
    if [ -n "$_c_file" ]; then
      [ -f "$_c_file" ] || return 1
      _check_stream < "$_c_file"
    else
      _check_stream
    fi
    return $?
  fi
  /system/bin/sha256sum "$@"
}
unzip() { "$RS_PAYLOAD_DIR/shims/unzip" "$@"; }
cd "$TMPDIR" || exit 1
. "$UNPACK_DIR/customize.sh" </dev/null
_cust_rc=$?
if [ "$_cust_rc" -eq 0 ]; then
  rm -f "$MODPATH/.rs_replace" "$MODPATH/.rs_remove"
  if [ -n "${REPLACE:-}" ]; then
    for _ri in $REPLACE; do
      case "$_ri" in /*) printf '%s\n' "$_ri" >> "$MODPATH/.rs_replace" ;; esac
    done
  fi
  if [ -n "${REMOVE:-}" ]; then
    for _ri in $REMOVE; do
      case "$_ri" in /*) printf '%s\n' "$_ri" >> "$MODPATH/.rs_remove" ;; esac
    done
  fi
fi
exit "$_cust_rc"
RCUST
      chmod 0755 "$CUST_TMP/run_cust.sh"

      run_mod_sh "$CUST_TMP/run_cust.sh" "$CUST_TMP/env.sh" 2>&1
      CUST_RC=$?
      rm -rf "$CUST_TMP" "$UNPACK" "$PAYLOAD/install.pid"
      [ "$CUST_RC" -eq 0 ] || { echo "ERR: customize.sh 失败 (rc=$CUST_RC)"; rm -rf "$STAGE"; exit 6; }
      [ -f "$STAGE/module.prop" ] || { echo "ERR: 未生成 module.prop"; rm -rf "$STAGE"; exit 7; }
    else
      rm -rf "$STAGE"; mv "$UNPACK" "$STAGE"
      if [ -d "$STAGE/zygisk" ]; then
        rm -f "$STAGE/zygisk/x86_64.so" "$STAGE/zygisk/x86.so" "$STAGE/zygisk/armeabi-v7a.so"
      fi
      chown -R 0:0 "$STAGE" 2>/dev/null || true
      find "$STAGE" -type d -exec chmod 0755 {} + 2>/dev/null || true
      find "$STAGE" -type f -name '*.sh' -exec chmod 0755 {} + 2>/dev/null || true
      [ -d "$STAGE/bin" ] && chmod -R 0755 "$STAGE/bin" 2>/dev/null || true
    fi
    if [ -d "$STAGE/zygisk" ]; then
      chmod 0755 "$STAGE/zygisk"
      find "$STAGE/zygisk" -type f -name '*.so' -exec chmod 0644 {} + 2>/dev/null || true
      chcon -R u:object_r:system_lib_file:s0 "$STAGE/zygisk" 2>/dev/null || true
    fi
    [ -f "$STAGE/module.prop.bak" ] || cp -f "$STAGE/module.prop" "$STAGE/module.prop.bak" 2>/dev/null || true
    rm -rf "$DEST"; mv "$STAGE" "$DEST" || { echo "ERR: 写入 $DEST 失败"; rm -rf "$STAGE"; exit 8; }
    echo "OK: 模块 $ID 已安装 (customize=$RAN_CUSTOMIZE)"; exit 0
    ;;

  install_manager)
    ID="$ARG2"; valid_mod_id "$ID" || exit 1; APK="$MODROOT/$ID/manager.apk"; [ -f "$APK" ] || exit 2
    TMP_APK="/data/local/tmp/.rs_mgr_${ID}.apk"; cp -f "$APK" "$TMP_APK" || exit 3; chmod 0644 "$TMP_APK"
    OUT=$(pm install -r --user 0 "$TMP_APK" 2>&1); RC=$?; rm -f "$TMP_APK"; echo "$OUT"; exit $RC ;;

  toggle_module)
    ID="$ARG2"; ENABLE="${ARG3:-1}"; valid_mod_id "$ID" || exit 1; DEST="$MODROOT/$ID"; [ -d "$DEST" ] || exit 2
    [ "$ENABLE" = "1" ] && { rm -f "$DEST/disable"; echo "OK: 已启用 $ID"; } || { touch "$DEST/disable"; echo "OK: 已禁用 $ID"; } ;;

  uninstall_module)
    ID="$ARG2"; valid_mod_id "$ID" || exit 1; DEST="$MODROOT/$ID"; [ -d "$DEST" ] || exit 2
    [ -f "$DEST/uninstall.sh" ] && (cd "$DEST" && run_mod_sh "$DEST/uninstall.sh") 2>&1 || true
    rm -rf "$DEST" "$PAYLOAD/svc_${ID}.log"; echo "OK: 已卸载 $ID" ;;

  run_action)
    ID="$ARG2"; valid_mod_id "$ID" || exit 1; DEST="$MODROOT/$ID"; [ -f "$DEST/action.sh" ] || exit 2
    install_shims; export PATH="$PAYLOAD/shims:$PATH"; cd "$DEST" && run_mod_sh "$DEST/action.sh" 2>&1 ;;

  run_mod_scripts)
    escape_cgroup "$$"
    TARGET="${ARG2:-all}"; RAN=0; install_shims; export PATH="$PAYLOAD/shims:$PATH"
    for d in "$MODROOT"/*; do
      [ -d "$d" ] || continue; id=$(basename "$d"); case "$id" in .*|rezygisk|zygisksu) continue ;; esac
      [ "$TARGET" != "all" ] && [ "$id" != "$TARGET" ] && continue; [ -f "$d/disable" ] && continue
      if [ -f "$d/post-fs-data.sh" ]; then echo "=== [$id] post-fs-data.sh ==="; (cd "$d" && MODDIR="$d" run_mod_sh "$d/post-fs-data.sh") 2>&1 || true; RAN=$((RAN + 1)); fi
      if [ -f "$d/service.sh" ]; then
        echo "=== [$id] service.sh ==="
        : > "$PAYLOAD/svc_${id}.log"
        if [ -x "$PAYLOAD/bin/busybox" ]; then
          if can_run_in_core; then
            (cd "$d" && ASH_STANDALONE=0 MODDIR="$d" setsid /system/bin/runcon u:r:rs_core:s0 "$PAYLOAD/bin/busybox" sh "$d/service.sh" </dev/null >>"$PAYLOAD/svc_${id}.log" 2>&1 &)
          else
            (cd "$d" && ASH_STANDALONE=0 MODDIR="$d" setsid "$PAYLOAD/bin/busybox" sh "$d/service.sh" </dev/null >>"$PAYLOAD/svc_${id}.log" 2>&1 &)
          fi
        elif can_run_in_core; then
          (cd "$d" && MODDIR="$d" setsid /system/bin/runcon u:r:rs_core:s0 /system/bin/sh "$d/service.sh" </dev/null >>"$PAYLOAD/svc_${id}.log" 2>&1 &)
        else
          (cd "$d" && MODDIR="$d" setsid /system/bin/sh "$d/service.sh" </dev/null >>"$PAYLOAD/svc_${id}.log" 2>&1 &)
        fi
        RAN=$((RAN + 1))
      fi
    done; echo "OK: 已触发 $RAN 个模块脚本" ;;

  read_sepolicy)
    ID="$ARG2"; valid_mod_id "$ID" || exit 1; F="$MODROOT/$ID/sepolicy.rule"; [ -f "$F" ] && cat "$F" || echo "(无 sepolicy.rule)" ;;

  read_svc_log)
    ID="$ARG2"; valid_mod_id "$ID" || exit 1; F="$PAYLOAD/svc_${ID}.log"; [ -f "$F" ] && tail -n 120 "$F" || echo "(暂无脚本日志)" ;;

  logs)
    print_crash_banner
    echo "=== 实时进程与注入快照 ==="
    _lz=$(get_pid1_zygote64)
    _linj=0; [ -n "$_lz" ] && grep -qE 'libzygisk\.so|\.nz/lib64' "/proc/$_lz/maps" 2>/dev/null && _linj=1
    _lmon=$(find_procs_by_exe zygiskd64 1 | tr '\n' ',' | sed 's/,$//')
    _lsud=$(get_su_daemon_pid)
    echo "Z64=$_lz INJ=$_linj TRACER=$(get_tracer) BRIDGE=$(get_pid1_bridge) MON=$_lmon SUD=$_lsud"
    if [ -r /sys/module/rs_vfs/parameters/stats ]; then
      echo ""
      echo "=== rs_vfs 实时统计 ==="
      cat /sys/module/rs_vfs/parameters/stats 2>/dev/null
      echo "hide_zw=$(cat /sys/module/rs_vfs/parameters/hide_zw 2>/dev/null) spoof_stat=$(cat /sys/module/rs_vfs/parameters/spoof_stat 2>/dev/null) hide_mounts=$(cat /sys/module/rs_vfs/parameters/hide_mounts 2>/dev/null) hide_uids=$(cat /sys/module/rs_vfs/parameters/hide_uids 2>/dev/null) su_uids=$(cat /sys/module/rs_vfs/parameters/su_uids 2>/dev/null)"
    fi
    if [ -s "$OVL_LIST" ]; then
      echo "OVL_MOUNTS:"
      cat "$OVL_LIST" 2>/dev/null
    fi
    echo ""
    echo "=== 最近软重启注入日志 ==="; [ -f "$REBOOT_LOG" ] && cat "$REBOOT_LOG" || echo "(暂无)"
    if [ -s "$MON_LOG" ]; then
      echo ""
      echo "=== NyaZygisk 阶段日志 ==="
      tail -n 40 "$MON_LOG"
    fi
    echo ""
    echo "=== dmesg (rz_sepolicy / rs_vfs) ==="; dmesg 2>/dev/null | grep -E 'rz_sepolicy|rs_vfs' | tail -n 25; echo ""
    if [ -s "$TRACE_LOG" ]; then
      echo ""
      echo "=== 黑匣子实时日志 (末 40 行) ==="
      tail -n 40 "$TRACE_LOG" 2>/dev/null
    fi
    if [ -f "$WORKDIR/.abort_msg" ]; then
      echo ""
      echo "=== NyaZygisk .abort_msg ==="
      cat "$WORKDIR/.abort_msg" 2>/dev/null
    fi
    echo ""
    echo "=== logcat (zygisk/nya) ==="; logcat -d 2>/dev/null | grep -ivE 'AccessibilityWindowManager|ContextAware|Typeface|Font' | grep -iE 'zygisk|nyazygisk|sys_bridge|rs_core' | tail -n 30 ;;

  *) echo "unknown cmd: $CMD"; exit 1 ;;
esac
