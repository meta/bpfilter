#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

# Probabilities must be printed as they were defined, in a format bfcli can
# parse: no rounding to 6 significant digits, no scientific notation.
${FROM_NS} ${BFCLI} chain load --from-str "chain test_proba BF_HOOK_TC_INGRESS ACCEPT
    rule
        meta.probability eq 0.00001%
        DROP
    rule
        meta.probability eq 99.99999%
        DROP
    rule
        meta.flow_probability eq 12.345678%
        DROP
    rule
        meta.probability eq 50%
        DROP
"

chain_output=$(${FROM_NS} ${BFCLI} chain get --name test_proba)
echo "$chain_output"
echo "$chain_output" | grep -q 'meta.probability eq 0.00001%'
echo "$chain_output" | grep -q 'meta.probability eq 99.99999%'
echo "$chain_output" | grep -q 'meta.flow_probability eq 12.345678%'
echo "$chain_output" | grep -q 'meta.probability eq 50%'

# The printed chain can be loaded again, and is printed the same way
${FROM_NS} ${BFCLI} chain flush --name test_proba
${FROM_NS} ${BFCLI} chain load --from-str "$(echo "$chain_output" | grep -v 'counters policy')"
[ "$(${FROM_NS} ${BFCLI} chain get --name test_proba)" = "$chain_output" ]
