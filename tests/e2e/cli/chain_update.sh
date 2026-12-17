#!/usr/bin/env bash
# Copyright (c) Meta Platforms, Inc. and affiliates.

. "$(dirname "$0")"/../e2e_test_util.sh

make_sandbox

# Failures
(! ${FROM_NS} ${BFCLI} chain update --from-str "")
(! ${FROM_NS} ${BFCLI} chain update --name invalid_name --from-str "chain chain_load_xdp_0 BF_HOOK_XDP ACCEPT")
(! ${FROM_NS} ${BFCLI} chain update --name chain_load_xdp_1 --from-str "chain chain_load_xdp_1 BF_HOOK_XDP ACCEPT")

# Chain exists and is not attached
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_load_xdp_2 BF_HOOK_XDP ACCEPT"
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_load_xdp_2 BF_HOOK_XDP DROP"
${FROM_NS} ${BFCLI} chain flush --name chain_load_xdp_2

# Chain exists and is attached
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_load_xdp_3 BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT"
ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_load_xdp_3 BF_HOOK_XDP ACCEPT rule ip4.proto icmp log transport counter DROP"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
${FROM_NS} ${BFCLI} chain update --name chain_load_xdp_3 --from-str "chain chain_load_xdp_3 BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT"
ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} ${BFCLI} chain flush --name chain_load_xdp_3

# A failed update leaves the chain unchanged. The update of an attached chain
# is a single link update, which fails once the interface is deleted.
${FROM_NS} ip link add bf_upd_a type veth peer name bf_upd_b
ifindex=$(${FROM_NS} ip -o link show bf_upd_a | awk '{print $1}' | cut -d: -f1)
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_rollback BF_HOOK_XDP{ifindex=${ifindex}} ACCEPT rule ip4.proto icmp DROP"
${FROM_NS} ip link del bf_upd_a
(! ${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_rollback BF_HOOK_XDP ACCEPT")
chain_output=$(${FROM_NS} ${BFCLI} chain get --name chain_update_rollback)
echo "$chain_output" | grep -q 'ip4.proto'
test "$(${FROM_NS} ls ${WORKDIR}/bpf/bpfilter/chain_update_rollback)" = "bf_link"
${FROM_NS} ${BFCLI} chain flush --name chain_update_rollback

# Same for a chain that is not attached: a bf_prog_tmp directory makes the
# replacement of the pinned program fail
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_rollback BF_HOOK_XDP ACCEPT rule ip4.proto icmp DROP"
${FROM_NS} mkdir ${WORKDIR}/bpf/bpfilter/chain_update_rollback/bf_prog_tmp
(! ${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_rollback BF_HOOK_XDP ACCEPT")
chain_output=$(${FROM_NS} ${BFCLI} chain get --name chain_update_rollback)
echo "$chain_output" | grep -q 'ip4.proto'
${FROM_NS} rmdir ${WORKDIR}/bpf/bpfilter/chain_update_rollback/bf_prog_tmp
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_rollback BF_HOOK_XDP ACCEPT"
chain_output=$(${FROM_NS} ${BFCLI} chain get --name chain_update_rollback)
(! echo "$chain_output" | grep -q 'ip4.proto')
${FROM_NS} ${BFCLI} chain flush --name chain_update_rollback

# A Netfilter chain publishes both new links before detaching the old ones. A
# failure to pin either new link leaves both old links attached and unchanged.
${FROM_NS} ping -4 -c 1 -W 0.1 127.0.0.1
${FROM_NS} ping -6 -c 1 -W 0.1 ::1
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_rollback_nf BF_HOOK_NF_LOCAL_IN{priority=101} DROP"
(! ${FROM_NS} ping -4 -c 1 -W 0.1 127.0.0.1)
(! ${FROM_NS} ping -6 -c 1 -W 0.1 ::1)
link_path=${WORKDIR}/bpf/bpfilter/chain_update_rollback_nf/bf_link
link_extra_path=${WORKDIR}/bpf/bpfilter/chain_update_rollback_nf/bf_link_extra
link_info=$(${FROM_NS} bpftool -j link show pinned ${link_path} | jq -r '[.id, .prog_id] | @tsv')
link_extra_info=$(${FROM_NS} bpftool -j link show pinned ${link_extra_path} | jq -r '[.id, .prog_id] | @tsv')
for blocked_pin in bf_link_tmp bf_link_extra_tmp; do
    ${FROM_NS} mkdir ${WORKDIR}/bpf/bpfilter/chain_update_rollback_nf/${blocked_pin}
    if update_output=$(${FROM_NS} ${BFCLI} chain update --from-str \
        "chain chain_update_rollback_nf BF_HOOK_NF_LOCAL_IN ACCEPT" 2>&1); then
        exit 1
    fi
    if test "${blocked_pin}" = bf_link_tmp; then
        echo "${update_output}" | grep -q "failed to pin BPF link"
    else
        echo "${update_output}" | grep -q "failed to pin extra BPF link"
    fi
    (! ${FROM_NS} ping -4 -c 1 -W 0.1 127.0.0.1)
    (! ${FROM_NS} ping -6 -c 1 -W 0.1 ::1)
    ${FROM_NS} ${BFCLI} chain get --name chain_update_rollback_nf | grep -q 'DROP'
    test "$(${FROM_NS} bpftool -j link show pinned ${link_path} | jq -r '[.id, .prog_id] | @tsv')" = "${link_info}"
    test "$(${FROM_NS} bpftool -j link show pinned ${link_extra_path} | jq -r '[.id, .prog_id] | @tsv')" = "${link_extra_info}"
    ${FROM_NS} rmdir ${WORKDIR}/bpf/bpfilter/chain_update_rollback_nf/${blocked_pin}
    test "$(${FROM_NS} find ${WORKDIR}/bpf/bpfilter/chain_update_rollback_nf/ -name 'bf_link*' -type f | wc -l)" = "2"
done
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_rollback_nf BF_HOOK_NF_LOCAL_IN ACCEPT"
${FROM_NS} ping -4 -c 1 -W 0.1 127.0.0.1
${FROM_NS} ping -6 -c 1 -W 0.1 ::1
${FROM_NS} ${BFCLI} chain get --name chain_update_rollback_nf | grep -q '{priority=101}'
test "$(${FROM_NS} find ${WORKDIR}/bpf/bpfilter/chain_update_rollback_nf/ -name 'bf_link*' -type f | wc -l)" = "2"
${FROM_NS} ${BFCLI} chain flush --name chain_update_rollback_nf

# A Netfilter chain is restored and updated without its extra link, which is
# pinned after the first one
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_no_extra BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT rule ip4.proto icmp DROP"
${FROM_NS} rm ${WORKDIR}/bpf/bpfilter/chain_update_no_extra/bf_link_extra
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
${FROM_NS} ${BFCLI} chain get --name chain_update_no_extra | grep -q 'ip4.proto'
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_no_extra BF_HOOK_NF_LOCAL_IN ACCEPT"
ping -c 1 -W 0.1 ${NS_IP_ADDR}
test "$(${FROM_NS} ls ${WORKDIR}/bpf/bpfilter/chain_update_no_extra | sort | xargs)" = "bf_link bf_link_extra"
${FROM_NS} ${BFCLI} chain flush --name chain_update_no_extra

# The chain's hook can't change, whether the chain is attached or not
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_hook_xdp BF_HOOK_XDP ACCEPT"
(! ${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_hook_xdp BF_HOOK_TC_INGRESS ACCEPT")
chain_output=$(${FROM_NS} ${BFCLI} chain get --name chain_update_hook_xdp)
echo "$chain_output" | grep -q 'chain chain_update_hook_xdp BF_HOOK_XDP ACCEPT'
${FROM_NS} ${BFCLI} chain flush --name chain_update_hook_xdp

${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_hook_nf BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT"
(! ${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_hook_nf BF_HOOK_NF_LOCAL_OUT ACCEPT")
chain_output=$(${FROM_NS} ${BFCLI} chain get --name chain_update_hook_nf)
echo "$chain_output" | grep -q 'chain chain_update_hook_nf BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT'
${FROM_NS} ${BFCLI} chain flush --name chain_update_hook_nf

# A Netfilter chain keeps its priority, even if the next priority is used
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_prio BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT"
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_prio_next BF_HOOK_NF_LOCAL_IN{priority=102} ACCEPT"
ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_prio BF_HOOK_NF_LOCAL_IN ACCEPT rule ip4.proto icmp DROP"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_prio BF_HOOK_NF_LOCAL_IN ACCEPT"
ping -c 1 -W 0.1 ${NS_IP_ADDR}
chain_output=$(${FROM_NS} ${BFCLI} chain get --name chain_update_prio)
echo "$chain_output" | grep -q 'chain chain_update_prio BF_HOOK_NF_LOCAL_IN{priority=101} ACCEPT'
prog_id=$(chain_prog_id chain_update_prio)
test "$(${FROM_NS} bpftool -j link show | jq --argjson prog_id "${prog_id}" \
    '[.[] | select(.type == "netfilter" and .prog_id == $prog_id and .prio == 101)] | length')" = "2"
${FROM_NS} ${BFCLI} chain flush --name chain_update_prio
${FROM_NS} ${BFCLI} chain flush --name chain_update_prio_next

# A chain at the highest valid priority uses lower temporary priorities
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_prio_max_next BF_HOOK_NF_LOCAL_IN{priority=2147483645} ACCEPT"
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_update_prio_max BF_HOOK_NF_LOCAL_IN{priority=2147483646} ACCEPT"
ping -c 1 -W 0.1 ${NS_IP_ADDR}
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_update_prio_max BF_HOOK_NF_LOCAL_IN ACCEPT rule ip4.proto icmp DROP"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
${FROM_NS} ${BFCLI} chain get --name chain_update_prio_max | grep -q '{priority=2147483646}'
${FROM_NS} ${BFCLI} chain flush --name chain_update_prio_max
${FROM_NS} ${BFCLI} chain flush --name chain_update_prio_max_next

# Counters are reset after chain update
${FROM_NS} ${BFCLI} chain set --from-str "chain chain_load_xdp_4 BF_HOOK_XDP{ifindex=${NS_IFINDEX}} ACCEPT
    rule ip4.proto icmp counter DROP
"
(! ping -c 1 -W 0.1 ${NS_IP_ADDR})
counter=$(get_counter chain_load_xdp_4 0)
test "$counter" = "1"
${FROM_NS} ${BFCLI} chain update --from-str "chain chain_load_xdp_4 BF_HOOK_XDP ACCEPT
    rule ip4.proto icmp counter DROP
"
counter=$(get_counter chain_load_xdp_4 0)
test "$counter" = "0"
${FROM_NS} ${BFCLI} chain flush --name chain_load_xdp_4
