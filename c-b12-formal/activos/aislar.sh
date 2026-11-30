#!/bin/bash
# Runs as root only inside the dedicated Linux namespaces created by the supervisor.
set -euo pipefail

test "$#" -eq 1
root=$1
test -d "$root/usr"
test -r "$root/candidate.py"
/usr/bin/mount --bind /usr "$root/usr"
/usr/bin/mount -o remount,bind,ro,nodev,nosuid "$root/usr"

exec /usr/sbin/chroot "$root" /usr/bin/env -i PATH=/usr/bin:/usr/sbin LANG=C.UTF-8 \
  /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups --bounding-set=-all --no-new-privs \
  /usr/bin/bash --noprofile --norc -euc '
    check_network() {
      local links routes
      links=$(/usr/sbin/ip -o link show)
      [[ "$links" =~ ^[0-9]+:\ lo:\ [^[:cntrl:]]+$ ]] || return 51
      routes=$(/usr/sbin/ip -o -4 route show table all)
      test -z "$routes" || return 52
      routes=$(/usr/sbin/ip -o -6 route show table all)
      test -z "$routes" || return 53
    }
    test "$EUID" -eq 65534
    check_network
    ulimit -f 512
    /usr/bin/python3 -I -B /candidate.py
    check_network
  '
