#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only

set -eu

# CTest supplies private mount and network namespaces for this test.
pin_dir=$(mktemp -d)
trap 'umount "$pin_dir" 2>/dev/null || true; rmdir "$pin_dir"' EXIT
mount -t bpf bpf "$pin_dir"
ip link set lo mtu 70000 up

port=32120
bfcli --bpffs-path "$pin_dir" chain set --from-str \
    "chain jumbo BF_HOOK_TC_INGRESS{ifindex=1} ACCEPT
         rule udp.dport eq $port counter ACCEPT"

timeout 10s python3 - "$port" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
address = socket.inet_pton(socket.AF_INET6, "::1")
data = b"x" * (65536 - 8)
udp_length = len(data) + 8
udp = struct.pack("!HHHH", port + 1, port, 0, 0)
pseudo = address + address + struct.pack("!I3xB", udp_length, socket.IPPROTO_UDP)
checksum = sum(word for (word,) in struct.iter_unpack("!H", pseudo + udp + data))
while checksum >> 16:
    checksum = (checksum & 0xffff) + (checksum >> 16)
udp = udp[:6] + struct.pack("!H", (~checksum & 0xffff) or 0xffff)

ipv6 = struct.pack("!IHBB16s16s", 6 << 28, 0, socket.IPPROTO_HOPOPTS, 64,
                   address, address)
hop = struct.pack("!BBBBI", socket.IPPROTO_UDP, 0, 0xc2, 4, udp_length + 8)
packet = ipv6 + hop + udp + data

with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as listener:
    listener.bind(("::1", port))
    listener.settimeout(4)
    # Inject at layer 2 so Linux's IPv6 receive path also checks the jumbogram.
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM) as sender:
        sender.sendto(packet, ("lo", 0x86dd))
    if listener.recv(len(data) + 1) != data:
        raise RuntimeError("received a different UDP payload")
PY

chain=$(bfcli --bpffs-path "$pin_dir" chain get --name jumbo)
grep -Eq 'error 0 packets 0 bytes$' <<< "$chain"
grep -Eq '^[[:space:]]+counters 1 packets [0-9]+ bytes$' <<< "$chain"
