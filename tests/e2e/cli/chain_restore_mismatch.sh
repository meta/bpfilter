#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

PIN_DIR=${WORKDIR}/bpf/bpfilter

ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_mismatch_0 BF_HOOK_NF_LOCAL_IN{priorities=101-102} ACCEPT"
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_mismatch_1 BF_HOOK_NF_LOCAL_IN{priorities=103-104} ACCEPT rule ip4.proto icmp DROP"

# The pins of chain_mismatch_0 resolve to the objects of chain_mismatch_1, one
# more at each step
${FROM_NS} ln -f ${PIN_DIR}/chain_mismatch_1/bf_link_extra ${PIN_DIR}/chain_mismatch_0/bf_link_extra
output=$(! ${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_0 2>&1)
echo "$output" | grep -q "pinned BPF link 'bf_link_extra' doesn't match the chain"

${FROM_NS} ln -f ${PIN_DIR}/chain_mismatch_1/bf_link ${PIN_DIR}/chain_mismatch_0/bf_link
output=$(! ${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_0 2>&1)
echo "$output" | grep -q "pinned BPF link 'bf_link' doesn't match the chain"

${FROM_NS} ln -f ${PIN_DIR}/chain_mismatch_1/bf_prog ${PIN_DIR}/chain_mismatch_0/bf_prog
output=$(! ${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_0 2>&1)
echo "$output" | grep -q "pinned BPF program 'bf_prog' doesn't match the chain"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
${FROM_NS} rm -r ${PIN_DIR}/chain_mismatch_0

# The directory of chain_mismatch_1 is renamed
${FROM_NS} mv ${PIN_DIR}/chain_mismatch_1 ${PIN_DIR}/chain_mismatch_2
output=$(! ${FROM_NS} ${BFCLI} chain get --name chain_mismatch_2 2>&1)
echo "$output" | grep -q "serialized chain 'chain_mismatch_1' doesn't match directory 'chain_mismatch_2'"
${FROM_NS} rm -r ${PIN_DIR}/chain_mismatch_2
