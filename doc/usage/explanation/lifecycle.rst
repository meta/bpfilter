Loading, attaching, and updating chains
=======================================

Defining a chain and having it filter packets are two different things. ``bfcli`` parses your chain, then ``libbpfilter`` converts it into a BPF program and loads it into the kernel. But the program won't filter anything until it's attached to its hook.

Loaded or attached?
-------------------

``chain load`` will load a chain into the kernel, without attaching it. ``chain attach`` will attach a loaded chain to its hook, using the hook options you provide. Why two steps? It allows you to prepare a chain in advance, and to only attach it when you need it.

``chain set`` does both: if the chain is defined with hook options it will be attached, otherwise it's only loaded. If a chain with the same name already exists, it's removed first, then the new chain is loaded. Hence, your traffic is not filtered for a short time, and if the new chain fails to load or attach, the previous one is not restored.

What happens once ``bfcli`` exits? Nothing: there is no daemon. Each chain has a directory in the BPF filesystem (in ``/sys/fs/bpf/bpfilter`` by default), so your chains keep filtering, and that's where the next ``bfcli`` command will find them. An attached chain pins its BPF link as ``bf_link`` (and ``bf_link_extra`` for a Netfilter chain, which needs one link for IPv4 and one for IPv6), and a chain that is not attached pins its BPF program as ``bf_prog``. Nothing else is pinned: ``bfcli`` finds the program from the link, then the maps from the program. Two of these maps hold what ``bfcli`` needs to restore the chain: ``bf_ctx`` holds the chain's definition, and ``bf_hookopts`` holds the hook options of an attached chain, as the kernel doesn't report all of them for a link. This requires ``CAP_SYS_ADMIN`` in the initial user namespace: with ``--with-bpf-token`` in a user namespace, you can create a chain, but you can't read, update, or remove it.

Replacing a chain
-----------------

If you want to replace a chain that is filtering traffic, ``chain set`` is not what you are looking for. ``chain update`` will atomically replace the existing chain with the new one: the chain stays attached, and every packet is processed either by the old chain or by the new one. The new chain must use the same name and the same hook. Its hook options are ignored, and the counters are reset. If the new chain fails to load, the existing one is left unchanged.

For an XDP, TC, or cgroup chain, the replacement is a single kernel operation on the pinned link: it either happens or it doesn't. This operation is ``BPF_LINK_UPDATE``, which replaces the program of an existing link. The kernel doesn't implement it for Netfilter links, so a Netfilter chain needs new links: ``bfcli`` attaches the new program at a temporary priority (the first free one among the 16 above the chain's priority), detaches the old program, attaches the new one at the chain's priority, then replaces the pinned links. During this sequence a packet can be processed, and counted, by both programs.

The pinned links are replaced last, so two failures are possible once the old program is detached:

- If the update fails or ``bfcli`` is killed before the pinned links are replaced, the chain's directory still holds the old links, which are detached. The new links are not pinned, so the kernel removes them when ``bfcli`` exits. ``chain get`` then prints the old chain, but no program is attached to the hook: the chain doesn't filter any packet. Run ``chain update`` again to attach it.
- A Netfilter chain has one link for IPv4 (``bf_link``) and one for IPv6 (``bf_link_extra``). If ``bfcli`` is killed after it replaced the first one and before it replaced the second one, the two pinned links don't attach the same program, and every command on the chain fails. Rename ``bf_link_extra_tmp`` to ``bf_link_extra`` in the chain's directory to repair it.

If you want to modify the hook options, you will have to use ``chain set``. ``ruleset set`` behaves the same way for the whole ruleset: all the existing chains are removed, then the new ones are loaded. It's not atomic, and if one of the new chains fails to load or attach, no chain is left.

Updating a set
--------------

What if you only want to change the content of a named set? ``chain update-set`` will add or remove elements atomically and preserve the counters, and a running ``chain logs`` keeps printing the chain's log entries. Only the updated set is loaded into the kernel again: the cost of the update doesn't depend on the size of the chain's other sets, unless they are hash sets with the same key format, which share a BPF map with the updated set. A blocklist is a good example: the addresses change over time, but the rule using them and the hook the chain is attached to don't.

Removing a chain
----------------

``chain flush`` will detach, unload, and remove a chain. ``ruleset flush`` will do the same for all the chains. Keep in mind that deleting the file you used to define a chain won't remove the chain from the kernel: once loaded, a chain doesn't depend on its file anymore.

See :doc:`../how-to/update-chain`, :doc:`../how-to/update-blocklist`, and :doc:`../how-to/remove-chain` for step-by-step guides, or :doc:`../reference/bfcli` for the exact behavior and options of each command.
