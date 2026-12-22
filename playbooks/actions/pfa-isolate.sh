#!/bin/bash
# PFA PB-03 host isolation (Sprint 11). Wazuh active response, run as root by wazuh-execd when the
# SOAR calls PUT /active-response with command "!pfa-isolate" AFTER an analyst approved it.
# Installed by Ansible (roles/wazuh_agent, tag pfa_isolate) on the containable lab VMs only.
#
# stdin: the Wazuh active-response JSON; parameters.extra_args = [isolate|release|status, <case id>, <ttl s>]
# Local use (the auto-release timer, an operator on the console): pfa-isolate --release-local <reason>
#
# isolate: evidence snapshot first (processes, sockets, sessions), then only these flows stay open:
#   - the Wazuh agent to the manager (10.10.10.1 tcp 1514/1515), so the host stays monitored;
#   - SSH from the management host (10.10.10.1 tcp 22), for forensics and the rollback.
# Everything else, IPv4 and IPv6, in and out, including established connections, is dropped.
# A systemd timer releases the host after the TTL (default 3600 s) if nobody does: a dead-man switch.
set -u
MGMT=10.10.10.1
IN=PFA-ISO-IN
OUT=PFA-ISO-OUT
STATE=/var/ossec/var/run/pfa-isolate.state
LOG=/var/ossec/logs/active-responses.log
SELF=/var/ossec/active-response/bin/pfa-isolate

log() { echo "$(date -u '+%Y/%m/%d %H:%M:%S') pfa-isolate: $*" >> "$LOG"; logger -t pfa-isolate "$*"; }

release() {
  for ipt in iptables ip6tables; do
    while $ipt -C INPUT -j "$IN" 2>/dev/null; do $ipt -D INPUT -j "$IN"; done
    while $ipt -C OUTPUT -j "$OUT" 2>/dev/null; do $ipt -D OUTPUT -j "$OUT"; done
    for c in "$IN" "$OUT"; do $ipt -F "$c" 2>/dev/null; $ipt -X "$c" 2>/dev/null; done
  done
  systemctl stop pfa-isolate-autorelease.timer pfa-isolate-autorelease.service 2>/dev/null
  rm -f "$STATE"
  log "released ($1)"
}

if [ "${1:-}" = "--release-local" ]; then
  release "local: ${2:-operator}"
  exit 0
fi

# wazuh-execd writes ONE JSON line and keeps stdin open (stateful responses answer on it):
# read exactly one line; waiting for end-of-file would hang forever (found in the Sprint 11 live test).
IFS= read -r -t 10 INPUT_JSON || true
ARGS=$(printf '%s' "$INPUT_JSON" | python3 -c '
import json, sys
try:
    a = json.load(sys.stdin).get("parameters", {}).get("extra_args", [])
except ValueError:
    a = []
print(" ".join(str(x) for x in a[:3]))')
read -r ACTION CASE TTL <<< "$ARGS"
ACTION=${ACTION:-}; CASE=${CASE:-none}; TTL=${TTL:-3600}
[[ "$CASE" =~ ^PFA-[0-9]{8}-[0-9]{4}$|^none$ ]] || { log "refused: bad case id"; exit 1; }
[[ "$TTL" =~ ^[0-9]+$ ]] && [ "$TTL" -ge 60 ] && [ "$TTL" -le 86400 ] || { log "refused: bad ttl"; exit 1; }

case "$ACTION" in
  isolate)
    if [ -f "$STATE" ]; then log "already isolated (case $CASE)"; exit 0; fi
    EVID=/var/ossec/logs/pfa-isolation-$CASE-$(date -u +%Y%m%dT%H%M%SZ).txt
    { echo "# evidence before isolation, case $CASE, $(date -u)"; echo "## processes"; ps -eo pid,ppid,user,lstart,cmd --sort=start_time | tail -n 300
      echo "## sockets"; ss -tunap; echo "## sessions"; who; echo "## last logins"; last -n 20; } > "$EVID" 2>&1
    chmod 640 "$EVID"
    iptables -N "$IN" 2>/dev/null; iptables -F "$IN"; iptables -N "$OUT" 2>/dev/null; iptables -F "$OUT"
    iptables -A "$IN" -i lo -j ACCEPT
    iptables -A "$IN" -s "$MGMT" -p tcp --dport 22 -j ACCEPT
    iptables -A "$IN" -s "$MGMT" -p tcp -m multiport --sports 1514,1515 -j ACCEPT
    iptables -A "$IN" -j DROP
    iptables -A "$OUT" -o lo -j ACCEPT
    iptables -A "$OUT" -d "$MGMT" -p tcp --sport 22 -j ACCEPT
    iptables -A "$OUT" -d "$MGMT" -p tcp -m multiport --dports 1514,1515 -j ACCEPT
    iptables -A "$OUT" -j DROP
    ip6tables -N "$IN" 2>/dev/null; ip6tables -F "$IN"; ip6tables -A "$IN" -i lo -j ACCEPT; ip6tables -A "$IN" -j DROP
    ip6tables -N "$OUT" 2>/dev/null; ip6tables -F "$OUT"; ip6tables -A "$OUT" -o lo -j ACCEPT; ip6tables -A "$OUT" -j DROP
    for ipt in iptables ip6tables; do
      $ipt -C INPUT -j "$IN" 2>/dev/null || $ipt -I INPUT 1 -j "$IN"
      $ipt -C OUTPUT -j "$OUT" 2>/dev/null || $ipt -I OUTPUT 1 -j "$OUT"
    done
    systemd-run --quiet --unit=pfa-isolate-autorelease --on-active="$TTL" "$SELF" --release-local "auto-release after ${TTL}s" 2>/dev/null
    echo "case=$CASE since=$(date -u +%s) ttl=$TTL evidence=$EVID" > "$STATE"
    log "isolated (case $CASE, auto-release in ${TTL}s, evidence $EVID)"
    ;;
  release)
    release "case $CASE"
    ;;
  status)
    if [ -f "$STATE" ]; then log "status: isolated $(cat "$STATE")"; else log "status: not isolated"; fi
    ;;
  *)
    log "refused: unknown action '$ACTION'"
    exit 1
    ;;
esac
exit 0
