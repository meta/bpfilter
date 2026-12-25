#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

${FROM_NS} ${BFCLI} chain set --from-str "chain test_meta_bytes BF_HOOK_XDP ACCEPT
    rule
        meta.bytes eq l3+12 { 192, 0, 2, 1 }
        counter
        DROP
    rule
        meta.bytes not eq l4+8 { 0xde, 0xad, 0xbe, 0xef }
        ACCEPT"

chain_output=$(${FROM_NS} ${BFCLI} chain get --name test_meta_bytes)
echo "$chain_output"
echo "$chain_output" | grep -q "meta.bytes eq l3+12 { 0xc0, 0x00, 0x02, 0x01 }"
echo "$chain_output" | grep -q "meta.bytes not eq l4+8 { 0xde, 0xad, 0xbe, 0xef }"

# Printed rules must parse back into a valid chain
reparse_chain=$(echo "$chain_output" | sed -E '/^[[:space:]]*counters /d')
${FROM_NS} ${BFCLI} chain set --dry-run --from-str "$reparse_chain"

${FROM_NS} ${BFCLI} chain flush --name test_meta_bytes
