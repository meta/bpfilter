#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

set -eu

# CTest supplies private mount and network namespaces for this test.
pin_dir=$(mktemp -d)
trap 'umount "$pin_dir" 2>/dev/null || true; rmdir "$pin_dir"' EXIT
mount -t bpf bpf "$pin_dir"
ip link set lo up mtu 1500 gso_max_size 185000 gro_max_size 185000 \
    gso_ipv4_max_size 185000 gro_ipv4_max_size 185000

check_big_tcp()
{
    local hook=$1 address=$2 destination_options=$3 port=$4
    local max_length=$((65535 + 14)) counters logs

    # Packet logs include Ethernet and, for IPv6, the fixed IP header.
    if [[ $address == ::1 ]]; then
        max_length=$((max_length + 40))
    fi

    bfcli --bpffs-path "$pin_dir" chain set --from-str \
        "chain big_tcp $hook ACCEPT
             rule tcp.dport eq $port log internet ACCEPT"

    if ! timeout 10s python3 - "$port" "$address" "$destination_options" <<'PY'
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

size = 8 * 1024 * 1024
port, address, destination_options = sys.argv[1:]
family = socket.AF_INET6 if address == "::1" else socket.AF_INET
with socket.socket(family, socket.SOCK_STREAM) as listener:
    listener.bind((address, int(port)))
    listener.listen()

    with socket.socket(family, socket.SOCK_STREAM) as client:
        if destination_options == "yes":
            # An eight-byte Destination Options header containing only PadN.
            client.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_DSTOPTS,
                              bytes([0, 0, 1, 4, 0, 0, 0, 0]))
        client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        client.settimeout(4)
        client.connect(listener.getsockname())
        peer, _ = listener.accept()
        with peer, ThreadPoolExecutor(max_workers=1) as pool:
            peer.settimeout(4)
            send = pool.submit(client.sendall, b"x" * size)
            remaining = size
            while remaining:
                data = peer.recv(min(remaining, 256 * 1024))
                if not data:
                    raise RuntimeError(f"TCP transfer ended with {remaining} bytes pending")
                remaining -= len(data)
            send.result()
PY
    then
        bfcli --bpffs-path "$pin_dir" chain get --name big_tcp
        return 1
    fi

    counters=$(bfcli --bpffs-path "$pin_dir" chain get --name big_tcp)
    if ! grep -Eq 'error 0 packets 0 bytes$' <<< "$counters"; then
        printf '%s\n' "$counters" >&2
        return 1
    fi

    # A successful transfer alone can hide a drop followed by retransmission.
    logs=$(timeout 2s stdbuf -oL bfcli --bpffs-path "$pin_dir" chain logs --name big_tcp) ||
        [ "$?" -eq 124 ]
    awk -v max_length="$max_length" '
        $2 == "Rule" && $3 == "#0" && $4 == "matched" && $5 > max_length { large = 1 }
        END {
            if (!large)
                print "No BIG TCP buffer reached the transport rule" > "/dev/stderr"
            exit !large
        }
    ' <<< "$logs"
    bfcli --bpffs-path "$pin_dir" chain flush --name big_tcp
}

check_big_tcp 'BF_HOOK_NF_LOCAL_OUT{priorities=101-102}' ::1 no 32120
check_big_tcp 'BF_HOOK_NF_LOCAL_OUT{priorities=101-102}' ::1 yes 32121
check_big_tcp 'BF_HOOK_TC_INGRESS{ifindex=1}' ::1 yes 32124
# Loopback uses generic XDP and feeds its transmit buffers into the receive path.
check_big_tcp 'BF_HOOK_XDP{ifindex=1}' 127.0.0.1 no 32122
check_big_tcp 'BF_HOOK_XDP{ifindex=1}' ::1 no 32123
