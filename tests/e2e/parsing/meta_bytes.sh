#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

bytes_64=$(printf '0x%02x, ' $(seq 0 62))0x3f
bytes_65=$(printf '0x%02x, ' $(seq 0 63))0x40

# Valid rules across packet hooks and syntax forms
${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { 0x45 } counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes l3+12 { 0xc0, 0x00, 0x02, 0x01 } counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_TC_INGRESS ACCEPT rule meta.bytes not eq l4+8 { 0xde, 0xad, 0xbe, 0xef } counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_TC_EGRESS ACCEPT rule meta.bytes not l4+0 { 0, 80, 255, 0x0a, 0XFF } counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_NF_LOCAL_IN ACCEPT rule meta.bytes eq L3+65535 { 0x01 } counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_CGROUP_SKB_INGRESS ACCEPT rule meta.bytes eq L4+0 { ${bytes_64} } counter DROP"
${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT
    rule
        meta.bytes eq l3+12 {
            0xc0, 0x00,
            0x02, 0x01
        }
        DROP"

# Bare anchor without +offset is rejected
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3 { 0x45 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l4 { 0x01 } DROP")

# Invalid anchors, offsets, byte lists, and values
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l2+0 { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l5+0 { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+ { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+-1 { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+-18446744073709551615 { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+65536 { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+4294967296 { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0x10 { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 {} DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { 0x01, } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { , 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { 0x100 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { 0x0x10 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { 256 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { -1 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { -18446744073709551615 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes eq l3+0 { ${bytes_65} } DROP")

# Unsupported operators and sets
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule meta.bytes range l3+0 { 0x01 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_XDP ACCEPT rule (meta.bytes) in { l3+0 { 0x01 } } DROP")

# Rejected on cgroup_sock_addr hooks
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_CGROUP_SOCK_ADDR_CONNECT4 ACCEPT rule meta.bytes eq l3+0 { 0x45 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_CGROUP_SOCK_ADDR_CONNECT6 ACCEPT rule meta.bytes eq l3+0 { 0x60 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_CGROUP_SOCK_ADDR_SENDMSG4 ACCEPT rule meta.bytes eq l4+0 { 0x00 } DROP")
(! ${BFCLI} ruleset set --dry-run --from-str "chain test BF_HOOK_CGROUP_SOCK_ADDR_SENDMSG6 ACCEPT rule meta.bytes eq l4+0 { 0x00 } DROP")
