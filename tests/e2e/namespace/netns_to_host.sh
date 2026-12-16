#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

(! ${FROM_NS} ${BFCLI} ruleset set --from-str "chain xdp BF_HOOK_XDP{iface=${HOST_IFINDEX}} ACCEPT rule ip4.proto icmp log link,transport counter DROP")
${FROM_NS} ping -c 1 -W 0.1 ${HOST_IP_ADDR}
${FROM_NS} ${BFCLI} ruleset set --from-str "chain tc BF_HOOK_TC_INGRESS{iface=${VETH_NS}} ACCEPT rule ip4.proto icmp log link,internet counter DROP"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
test "$(get_counter tc 0)" = "1"
${FROM_NS} ${BFCLI} ruleset flush
