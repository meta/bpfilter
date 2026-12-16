#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

# Create non-attached chain, verify discovery and attachment
${FROM_NS} ${BFCLI} chain set --from-str "chain test_chain BF_HOOK_XDP ACCEPT"
${FROM_NS} ${BFCLI} chain attach --name test_chain --option iface=${VETH_NS}

# Non-attached chain with sets: set elements persist, chain can be attached
${FROM_NS} ${BFCLI} chain set --from-str "chain test_chain BF_HOOK_XDP ACCEPT
    set myset (ip4.saddr) in { ${HOST_IP_ADDR}; 192.168.1.2 }
    set empty_set (ip4.saddr) in {}
    rule (ip4.saddr) in myset counter DROP
    rule (ip4.saddr) in empty_set ACCEPT"
ping -c 1 -W 0.1 ${NS_IP_ADDR}

# Chain with sets is discoverable from bpffs
chain_output=$(${FROM_NS} ${BFCLI} chain get --name test_chain)
echo "$chain_output"
echo "$chain_output" | grep -q "${HOST_IP_ADDR}"
echo "$chain_output" | grep -q "192.168.1.2"
echo "$chain_output" | grep -q "empty_set"

# Attach and verify filtering works
${FROM_NS} ${BFCLI} chain attach --name test_chain --option iface=${VETH_NS}
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})

${FROM_NS} ${BFCLI} chain flush --name test_chain
