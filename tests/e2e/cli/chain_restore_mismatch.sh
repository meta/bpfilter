#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

PIN_DIR=${WORKDIR}/bpf/bpfilter

ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_mismatch_0 BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT"
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_mismatch_1 BF_HOOK_NF_LOCAL_IN{priority=103} ACCEPT rule ip4.proto icmp DROP"

# The pins of chain_mismatch_0 resolve to the objects of chain_mismatch_1, one
# more at each step
${FROM_NS} ln -f ${PIN_DIR}/chain_mismatch_1/bf_link_extra ${PIN_DIR}/chain_mismatch_0/bf_link_extra
output=$(! ${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_0 2>&1)
echo "$output" | grep -q "pinned BPF link 'bf_link_extra' doesn't match the chain"

# The chain is restored from its link: the link of another chain holds the
# program, and so the serialized chain, of that other chain
${FROM_NS} ln -f ${PIN_DIR}/chain_mismatch_1/bf_link ${PIN_DIR}/chain_mismatch_0/bf_link
(! ${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_0)
(! ${FROM_NS} ${BFCLI} chain get --name chain_mismatch_0)
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
${FROM_NS} rm -r ${PIN_DIR}/chain_mismatch_0

# Same for the program of a chain that is not attached
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_mismatch_3 BF_HOOK_NF_LOCAL_IN ACCEPT"
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_mismatch_4 BF_HOOK_NF_LOCAL_IN ACCEPT"
${FROM_NS} ln -f ${PIN_DIR}/chain_mismatch_4/bf_prog ${PIN_DIR}/chain_mismatch_3/bf_prog
(! ${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_3)
(! ${FROM_NS} ${BFCLI} chain get --name chain_mismatch_3)
${FROM_NS} rm -r ${PIN_DIR}/chain_mismatch_3
${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_4

# The directory of chain_mismatch_1 is renamed
${FROM_NS} mv ${PIN_DIR}/chain_mismatch_1 ${PIN_DIR}/chain_mismatch_2
output=$(! ${FROM_NS} ${BFCLI} chain get --name chain_mismatch_2 2>&1)
echo "$output" | grep -q "serialized chain 'chain_mismatch_1' doesn't match directory 'chain_mismatch_2'"
${FROM_NS} rm -r ${PIN_DIR}/chain_mismatch_2

# A chain created by an older version pins its context map: it can't be
# restored, and its directory has to be removed
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain chain_mismatch_healthy BF_HOOK_XDP ACCEPT"
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain chain_mismatch_5 BF_HOOK_NF_LOCAL_IN{priority=105} ACCEPT rule ip4.proto icmp DROP"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
${FROM_NS} bpftool map create ${PIN_DIR}/chain_mismatch_5/bf_ctx type array key 4 value 4 entries 1 name bf_ctx
(! ${FROM_NS} ${BFCLI} chain get --name chain_mismatch_5)
(! ${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_5)
(! ${FROM_NS} ${BFCLI} chain set --from-str "chain chain_mismatch_5 BF_HOOK_NF_LOCAL_IN ACCEPT")

# Replacing the ruleset fails before it removes a chain it can't restore
(! ${FROM_NS} ${BFCLI} ruleset set --from-str \
    "chain chain_mismatch_replacement BF_HOOK_NF_LOCAL_IN{priority=107} ACCEPT")
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
${FROM_NS} test ! -e ${PIN_DIR}/chain_mismatch_replacement
${FROM_NS} ${BFCLI} chain get --name chain_mismatch_healthy

${FROM_NS} rm -r ${PIN_DIR}/chain_mismatch_5
ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_healthy
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_mismatch_5 BF_HOOK_NF_LOCAL_IN ACCEPT"
${FROM_NS} ${BFCLI} chain flush --name chain_mismatch_5
