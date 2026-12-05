#!/usr/bin/env bash
# Leak capture for the TCPClientInterface SOCKS5 dialer (no root needed).
#
# Builds the interfaces test binary, then runs TestSOCKS5LeakCapture inside a
# fresh user+network+mount namespace: only lo exists, and /etc/resolv.conf is
# bind-mounted to "nameserver 127.0.0.53" so a local DNS lookup would cross lo
# where the test's AF_PACKET capture can see it. The test's direct-dial phase
# is the positive control (it must see the DNS query and the SYN).
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
go test -c -o "$work/interfaces.test" ./pkg/interfaces/
printf 'nameserver 127.0.0.53\n' > "$work/resolv.conf"
unshare -rnm sh -c '
  set -e
  mount --bind "$1/resolv.conf" /etc/resolv.conf
  ip link set lo up
  RNS_SOCKS_LEAK_NETNS=1 GODEBUG=netdns=go "$1/interfaces.test" \
    -test.run "^TestSOCKS5LeakCapture$" -test.v -test.count=1
' sh "$work"
