#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

PIN_DIR="${WORKDIR}/bpf/bpfilter/test_chain"

link_id() {
    ${FROM_NS} bpftool -j link show pinned ${PIN_DIR}/bf_link | jq '.id'
}

# Create attached chain, verify filtering. The link is the only pin.
${FROM_NS} ${BFCLI} chain set --from-str "chain test_chain BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT"
ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} ${BFCLI} ruleset get | grep "^chain" | awk 'END{exit NR!=1}'
test "$(${FROM_NS} ls ${PIN_DIR})" = "bf_link"
LINK_ID=$(link_id)
PROG_ID=$(chain_prog_id test_chain)

# Update chain: the pinned link is kept, and runs a new program
${FROM_NS} ${BFCLI} chain update --from-str "chain test_chain BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT rule meta.l4_proto eq icmp DROP"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
test "$(${FROM_NS} ls ${PIN_DIR})" = "bf_link"
test "$(link_id)" = "${LINK_ID}"
test "$(chain_prog_id test_chain)" != "${PROG_ID}"

# Chain is still discoverable from bpffs after update
${FROM_NS} ${BFCLI} ruleset get | grep "^chain" | awk 'END{exit NR!=1}'
${FROM_NS} ${BFCLI} chain get --name test_chain | grep -q "meta.l4_proto eq icmp"

# A chain that is not attached is restored from its pinned program
${FROM_NS} ${BFCLI} chain set --from-str "chain test_chain BF_HOOK_XDP ACCEPT"
test "$(${FROM_NS} ls ${PIN_DIR})" = "bf_prog"
PROG_ID=$(chain_prog_id test_chain)
${FROM_NS} ${BFCLI} chain update --from-str "chain test_chain BF_HOOK_XDP ACCEPT rule meta.l4_proto eq icmp DROP"
test "$(${FROM_NS} ls ${PIN_DIR})" = "bf_prog"
test "$(chain_prog_id test_chain)" != "${PROG_ID}"
${FROM_NS} ${BFCLI} chain get --name test_chain | grep -q "meta.l4_proto eq icmp"

# Attaching the chain replaces the pinned program with the pinned link
${FROM_NS} ${BFCLI} chain attach --name test_chain --option ifindex=${NS_IFINDEX}
test "$(${FROM_NS} ls ${PIN_DIR})" = "bf_link"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})

${FROM_NS} ${BFCLI} chain flush --name test_chain
${FROM_NS} test ! -e ${PIN_DIR}
