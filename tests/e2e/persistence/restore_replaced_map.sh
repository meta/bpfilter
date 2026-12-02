#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

PIN_DIR=${WORKDIR}/bpf/bpfilter

# The context pin resolves to the chain's counters map
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_replaced_ctx BF_HOOK_XDP ACCEPT rule ip4.proto icmp counter DROP"
${FROM_NS} ln -f ${PIN_DIR}/chain_replaced_ctx/bf_cmap ${PIN_DIR}/chain_replaced_ctx/bf_ctx
output=$(! ${FROM_NS} ${BFCLI} chain get --name chain_replaced_ctx 2>&1)
echo "$output" | grep -q "unexpected context map"
${FROM_NS} rm -r ${PIN_DIR}/chain_replaced_ctx

# The counters pin resolves to the chain's context map
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_replaced_cmap BF_HOOK_XDP ACCEPT rule ip4.proto icmp counter DROP"
${FROM_NS} ln -f ${PIN_DIR}/chain_replaced_cmap/bf_ctx ${PIN_DIR}/chain_replaced_cmap/bf_cmap
output=$(! ${FROM_NS} ${BFCLI} chain get --name chain_replaced_cmap 2>&1)
echo "$output" | grep -q "unexpected counters map"
${FROM_NS} rm -r ${PIN_DIR}/chain_replaced_cmap
