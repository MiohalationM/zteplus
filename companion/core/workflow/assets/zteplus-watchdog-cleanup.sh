#!/bin/sh
# zteplus emergency cleanup for ZTE BE5100 / ZXSLC SR7100 (V1.0.0.4B8.8000+)
#
# Standalone BusyBox script.  It must work even when the zteplus daemon was
# SIGKILLed or OOM-killed, so it depends on nothing but the ROM BusyBox.
#
# HARD RULES (4B8 runtime constraints)
#   1. NEVER delete a rule by line number.  On 4B8, `iptables -D <chain> <num>`
#      returns EMLINK for "-i br0 -m mac" rules.  Every deletion below replays
#      the exact argv of an `iptables -S` line.
#   2. NEVER touch foreign chains, rules or routing tables.  Only ZTEPLUS_* jump
#      rules inside PREROUTING/FORWARD/INPUT and the ZTEPLUS_* chains are removed.
#   3. ALWAYS keep ZTEPLUS_SEC_GUARD: it is the security steward and is
#      independent of DNS filtering or legacy chains.
#   4. Flush any leftover legacy proxy chains safely if present from an older
#      installation, without creating or managing proxy rules.
#   5. Restore the stock ip_forward=0 only when zteplus recorded that it
#      changed it (marker file in the runtime dir).
#
# Exit code 0 means "stock direct path restored".

set -uf

BB="${ZTEPLUS_BUSYBOX:-}"
if [ -z "$BB" ]; then
  if [ -x /lxc/lxclower/bin/busybox ]; then
    BB=/lxc/lxclower/bin/busybox
  elif [ -x /bin/busybox ]; then
    BB=/bin/busybox
  else
    BB=/lxc/lxclower/bin/busybox
  fi
fi
RUN_DIR="${ZTEPLUS_RUN_DIR:-/var/run/zteplus}"
MARKER="$RUN_DIR/ipforward-owned"
LOG="${ZTEPLUS_CLEANUP_LOG:-$RUN_DIR/logs/cleanup.log}"
case "$LOG" in
  */*) LOG_DIR=${LOG%/*}; LOG_DIR=${LOG_DIR:-/} ;;
  *) LOG_DIR=. ;;
esac

# Fixed chain names.  Keep in sync with internal/dataplane/manager.go.
CAPTURE_NAT="ZTEPLUS_DNS_REDIR ZTEPLUS_TCP_REDIR"
CAPTURE_MANGLE="ZTEPLUS_UDP_MARK"
CAPTURE_FILTER="ZTEPLUS_FWD_GUARD"
SEC_CHAIN="ZTEPLUS_SEC_GUARD"

# Parent chains that may hold our jumps: "<table> <parent> <target>"
JUMPS="nat:PREROUTING:ZTEPLUS_DNS_REDIR nat:PREROUTING:ZTEPLUS_TCP_REDIR mangle:PREROUTING:ZTEPLUS_UDP_MARK filter:FORWARD:ZTEPLUS_FWD_GUARD"

log() {
  msg="$1"
  if [ -d "$LOG_DIR" ]; then
    printf '%s zteplus-cleanup: %s\n' "$($BB date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo '-')" "$msg" >>"$LOG" 2>/dev/null
  fi
  printf 'zteplus-cleanup: %s\n' "$msg" >&2
}

[ -x "$BB" ] || { echo "zteplus-cleanup: ROM busybox missing" >&2; exit 1; }

# delete_spec is intentionally not used directly; remove_jump/purge_chain below
# both replay the exact "-S" argv, which is the only safe deletion form on 4B8.

# remove_jump <table> <parent> <target>
remove_jump() {
  table="$1"; parent="$2"; target="$3"
  while :; do
    line=$("$capture_tool" -t "$table" -S "$parent" 2>/dev/null | $BB awk -v p="$parent" -v t="$target" '$1=="-A" && $2==p && NF>=4 && $(NF-1)=="-j" && $NF==t {print; exit}')
    [ -n "$line" ] || break
    args=$($BB echo "$line" | $BB sed 's/^-A [^ ]* //')
    # shellcheck disable=SC2086
    "$capture_tool" -t "$table" -D "$parent" $args 2>/dev/null || break
  done
}

# purge_chain <table> <chain>: flush by spec, then delete the chain.
purge_chain() {
  table="$1"; chain="$2"
  "$capture_tool" -t "$table" -S "$chain" >/dev/null 2>&1 || return 0
  while :; do
    line=$("$capture_tool" -t "$table" -S "$chain" 2>/dev/null | $BB grep -F -- "-A $chain " | $BB sed -n 1p)
    [ -n "$line" ] || break
    args=$($BB echo "$line" | $BB sed 's/^-A [^ ]* //')
    # shellcheck disable=SC2086
    "$capture_tool" -t "$table" -D "$chain" $args 2>/dev/null || break
  done
  "$capture_tool" -t "$table" -X "$chain" 2>/dev/null || true
}

# purge_plugin_chains: sweep any dynamic ZTEPLUS_PLUG_* NAT chains created by plugins.
purge_plugin_chains() {
  for chain in $("$capture_tool" -t nat -S 2>/dev/null | $BB awk '$1=="-N" && $2 ~ /^ZTEPLUS_PLUG_/ {print $2}'); do
    remove_jump nat PREROUTING "$chain"
    purge_chain nat "$chain"
  done
}

log "start (run_dir=$RUN_DIR)"

# Restore access when the console is down. The daemon restores saved pauses
# at startup. Match only exact jumps into our dedicated filter chain.
for tool in iptables ip6tables; do
  "$tool" -S ZTEPLUS_PAUSED >/dev/null 2>&1 || continue
  for parent in INPUT FORWARD; do
    "$tool" -S "$parent" 2>/dev/null | "$BB" grep ' -j ZTEPLUS_PAUSED$' | while read -r op chain args; do
      [ "$op" = -A ] && [ "$chain" = "$parent" ] || continue
      "$tool" -D "$parent" $args 2>/dev/null || break
    done
  done
  "$tool" -F ZTEPLUS_PAUSED 2>/dev/null || true
  "$tool" -X ZTEPLUS_PAUSED 2>/dev/null || true
done

# ---------------------------------------------------------------------------
# 1. Remove our jumps first so no new packet can enter a capture chain.
# ---------------------------------------------------------------------------
capture_tool=ip6tables
nat6=0
if command -v ip6tables >/dev/null 2>&1 && { ip6tables -t nat -S PREROUTING >/dev/null 2>&1 || "$BB" grep -qx nat /proc/net/ip6_tables_names 2>/dev/null; }; then
  nat6=1
  remove_jump nat PREROUTING ZTEPLUS_TCP_REDIR
  purge_chain nat ZTEPLUS_TCP_REDIR
  purge_plugin_chains
fi
capture_tool=iptables
for entry in $JUMPS; do
  table=${entry%%:*}
  rest=${entry#*:}
  parent=${rest%%:*}
  target=${rest#*:}
  remove_jump "$table" "$parent" "$target"
done
purge_plugin_chains

# ---------------------------------------------------------------------------
# 2. Flush and delete the capture chains (never SEC_GUARD).
# ---------------------------------------------------------------------------
for c in $CAPTURE_NAT; do purge_chain nat "$c"; done
for c in $CAPTURE_MANGLE; do purge_chain mangle "$c"; done
for c in $CAPTURE_FILTER; do purge_chain filter "$c"; done

# IPv6 DNS anti-leak guard: remove INPUT/FORWARD jumps and purge the chain so
# emergency bypass/crash recovery restores stock IPv6 DNS path cleanly.
if command -v ip6tables >/dev/null 2>&1 && ip6tables -S ZTEPLUS_DNS6_GUARD >/dev/null 2>&1; then
  for parent in INPUT FORWARD; do
    while :; do
      line=$(ip6tables -S "$parent" 2>/dev/null | $BB awk -v p="$parent" -v t="ZTEPLUS_DNS6_GUARD" '$1=="-A" && $2==p && NF>=4 && $(NF-1)=="-j" && $NF==t {print; exit}')
      [ -n "$line" ] || break
      args=$($BB echo "$line" | $BB sed 's/^-A [^ ]* //')
      # shellcheck disable=SC2086
      ip6tables -D "$parent" $args 2>/dev/null || break
    done
  done
  while :; do
    line=$(ip6tables -S ZTEPLUS_DNS6_GUARD 2>/dev/null | $BB grep -F -- "-A ZTEPLUS_DNS6_GUARD " | $BB sed -n 1p)
    [ -n "$line" ] || break
    args=$($BB echo "$line" | $BB sed 's/^-A [^ ]* //')
    # shellcheck disable=SC2086
    ip6tables -D ZTEPLUS_DNS6_GUARD $args 2>/dev/null || break
  done
  ip6tables -X ZTEPLUS_DNS6_GUARD 2>/dev/null || true
fi

# ---------------------------------------------------------------------------
# 3. tun_only reservation: delete pref 100 ONLY if the line is exactly ours,
#    and only our own default route in table 1000.
# ---------------------------------------------------------------------------
if ip rule show 2>/dev/null | $BB grep -qE '^100:.*fwmark 0x0*100000(/0x(ffffffff|0*100000))?.*lookup 1000'; then
  # Delete the exact owned tuple only - never "ip rule del pref 100".
  ip rule del pref 100 fwmark 0x00100000/0xffffffff lookup 1000 2>/dev/null || true
  log "removed our ip rule pref 100"
fi
if ip route show table 1000 2>/dev/null | $BB grep -q '^default dev tun0'; then
  ip route del default dev tun0 table 1000 2>/dev/null || true
  log "removed table 1000 default route"
fi

# ---------------------------------------------------------------------------
# 3b. SideStore LAN loopback reflector cleanup: remove our two exact
#     10.7.0.1/32 <-> sidestore filter FORWARD ACCEPT rules via exact
#     `iptables -S FORWARD` replay (never -w, never numeric deletion) and
#     delete the sidestore TUN interface.
# ---------------------------------------------------------------------------
sidestore_cleaned=0
for spec in \
  "-d 10.7.0.1/32 -i br0 -o sidestore -j ACCEPT" \
  "-s 10.7.0.1/32 -i sidestore -o br0 -j ACCEPT"
do
  while :; do
    line=$(iptables -t filter -S FORWARD 2>/dev/null | $BB awk -v target="-A FORWARD $spec" '$0 == target { print; exit }')
    [ -n "$line" ] || break
    args=$($BB echo "$line" | $BB sed 's/^-A [^ ]* //')
    # shellcheck disable=SC2086
    iptables -t filter -D FORWARD $args 2>/dev/null || break
    sidestore_cleaned=1
  done
done
if ip link show dev sidestore >/dev/null 2>&1; then
  sidestore_cleaned=1
fi
ip link del sidestore 2>/dev/null || true
if [ "$sidestore_cleaned" -eq 1 ]; then
  log "removed SideStore reflector rules/interface"
fi

# ---------------------------------------------------------------------------
# 4. Restore stock ip_forward=0 only if we were the one who changed it.
# ---------------------------------------------------------------------------
fwd_ok=1
if [ -f "$MARKER" ]; then
  if [ "$($BB cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ]; then
    $BB echo 0 >/proc/sys/net/ipv4/ip_forward 2>/dev/null || true
  fi
  if [ "$($BB cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "0" ]; then
    log "ip_forward restored to 0"
    $BB rm -f "$MARKER"
  else
    log "ERROR: ip_forward restoration failed"
    fwd_ok=0
  fi
fi

# ---------------------------------------------------------------------------
# 5. Verify: no capture residue, SEC_GUARD still intact, ip_forward=0.
# ---------------------------------------------------------------------------
rc=0
# Keep the final scan streaming. A command failure must never look like an
# empty ruleset, and unrelated rules or comments are not ownership evidence.
verify_table() {
  count=$( { "$@" -S 2>/dev/null || echo READ_FAILED; } | "$BB" awk '
    $1 == "READ_FAILED" { failed=1 }
    $1 == "-N" || $1 == "-A" {
      for (i=2; i<=NF; i++) {
        if ((i==2 || $(i-1)=="-j") && $i ~ /^(ZTEPLUS_(DNS_REDIR|TCP_REDIR|UDP_MARK|FWD_GUARD|DNS6_GUARD|PAUSED)$|ZTEPLUS_PLUG_)/) {
          left++; break
        }
      }
    }
    END { if (failed) print "unknown"; else print left+0 }
  ') || count=unknown
  case "$count" in
    0) return 0 ;;
    unknown|'') log "ERROR: unable to verify $*" ;;
    *) log "ERROR: $count capture rule(s) still present in $*" ;;
  esac
  return 1
}
verify_table iptables -t nat || rc=1
verify_table iptables -t mangle || rc=1
verify_table iptables || rc=1
if command -v ip6tables >/dev/null 2>&1; then
  verify_table ip6tables || rc=1
  if [ "$nat6" = 1 ]; then verify_table ip6tables -t nat || rc=1; fi
else
  log "WARN: ip6tables unavailable, IPv6 status unknown"
  rc=1
fi
if iptables -S "$SEC_CHAIN" >/dev/null 2>&1; then
  log "ZTEPLUS_SEC_GUARD preserved"
else
  log "WARN: ZTEPLUS_SEC_GUARD absent (security steward will reinstall it)"
fi
fwd=$($BB cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo unknown)
[ "$fwd" = "0" ] || { log "WARN: ip_forward=$fwd"; }
[ "$fwd_ok" -eq 1 ] || rc=1

if [ "$rc" -eq 0 ]; then
  log "done: stock direct path restored"
fi
exit "$rc"
