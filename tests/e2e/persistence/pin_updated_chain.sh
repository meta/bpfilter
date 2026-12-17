#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

PIN_ROOT="${WORKDIR}/bpf/bpfilter"
PIN_DIR="${PIN_ROOT}/test_chain"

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

# An interrupted update of an unattached chain can leave the replacement
# program pinned under its temporary name. Flush removes both program pins and
# the chain directory, so the name can be reused immediately.
PROG_PIN_DIR="${PIN_ROOT}/test_stale_prog"
${FROM_NS} ${BFCLI} chain set --from-str "chain test_stale_prog BF_HOOK_XDP ACCEPT"
${FROM_NS} bpftool prog pin \
    pinned ${PROG_PIN_DIR}/bf_prog ${PROG_PIN_DIR}/bf_prog_tmp
${FROM_NS} ${BFCLI} chain flush --name test_stale_prog
${FROM_NS} test ! -e ${PROG_PIN_DIR}
${FROM_NS} ${BFCLI} chain set --from-str "chain test_stale_prog BF_HOOK_XDP ACCEPT"
${FROM_NS} ${BFCLI} chain flush --name test_stale_prog

# An interrupted Netfilter update can leave the replacement links attached and
# pinned under temporary names. A retry removes these pins before it searches
# for a free priority, so the stale replacement cannot block every candidate.
OLD_PIN_DIR="${PIN_ROOT}/test_stale_links"
NEW_PIN_DIR="${PIN_ROOT}/test_stale_links_new"
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain test_stale_links BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT"
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain test_stale_links_new BF_HOOK_NF_LOCAL_IN{priority=102} ACCEPT rule ip4.proto icmp DROP"
${FROM_NS} mv ${NEW_PIN_DIR}/bf_link ${OLD_PIN_DIR}/bf_link_tmp
${FROM_NS} mv ${NEW_PIN_DIR}/bf_link_extra ${OLD_PIN_DIR}/bf_link_extra_tmp
${FROM_NS} rmdir ${NEW_PIN_DIR}
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})

# Occupy every other candidate. Priority 102 becomes available only when the
# retry removes the interrupted replacement pins.
for priority in $(seq 103 117); do
    ${FROM_NS} ${BFCLI} chain set --from-str \
        "chain test_blocker_${priority} BF_HOOK_NF_LOCAL_IN{priority=${priority}} ACCEPT"
done
${FROM_NS} ${BFCLI} chain update --from-str \
    "chain test_stale_links BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT rule ip4.proto icmp DROP"
${FROM_NS} test ! -e ${OLD_PIN_DIR}/bf_link_tmp
${FROM_NS} test ! -e ${OLD_PIN_DIR}/bf_link_extra_tmp
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})

# Leave another interrupted replacement for flush to detach and remove.
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain test_stale_links_new BF_HOOK_NF_LOCAL_IN{priority=102} ACCEPT rule ip4.proto icmp DROP"
${FROM_NS} mv ${NEW_PIN_DIR}/bf_link ${OLD_PIN_DIR}/bf_link_tmp
${FROM_NS} mv ${NEW_PIN_DIR}/bf_link_extra ${OLD_PIN_DIR}/bf_link_extra_tmp
${FROM_NS} rmdir ${NEW_PIN_DIR}

# Flush removes the canonical and temporary links, so the chain name can be
# reused and neither program keeps filtering.
${FROM_NS} ${BFCLI} chain flush --name test_stale_links
for priority in $(seq 103 117); do
    ${FROM_NS} ${BFCLI} chain flush --name test_blocker_${priority}
done
ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} test ! -e ${OLD_PIN_DIR}
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain test_stale_links BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT"
${FROM_NS} ${BFCLI} chain flush --name test_stale_links

# A temporary-path cleanup failure keeps the canonical links pinned. The
# operator can remove the obstacle and retry the flush without losing state.
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain test_cleanup_retry BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT"
CLEANUP_PIN_DIR="${PIN_ROOT}/test_cleanup_retry"
OTHER_PIN_DIR="${PIN_ROOT}/test_cleanup_other"
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain test_cleanup_other BF_HOOK_XDP ACCEPT"
${FROM_NS} mkdir ${CLEANUP_PIN_DIR}/bf_link_tmp
(! ${FROM_NS} ${BFCLI} ruleset flush)
${FROM_NS} test -e ${CLEANUP_PIN_DIR}/bf_link
${FROM_NS} test -e ${CLEANUP_PIN_DIR}/bf_link_extra
${FROM_NS} test ! -d ${OTHER_PIN_DIR}
${FROM_NS} rmdir ${CLEANUP_PIN_DIR}/bf_link_tmp
${FROM_NS} ${BFCLI} ruleset flush

# A dangling temporary-path symlink is removed without following it.
${FROM_NS} ${BFCLI} chain set --from-str \
    "chain test_symlink_cleanup BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT"
SYMLINK_PIN_DIR="${PIN_ROOT}/test_symlink_cleanup"
${FROM_NS} ln -s missing ${SYMLINK_PIN_DIR}/bf_link_tmp
${FROM_NS} ${BFCLI} ruleset flush
${FROM_NS} test ! -d ${SYMLINK_PIN_DIR}
