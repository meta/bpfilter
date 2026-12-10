Loading, attaching, and updating chains
=======================================

Defining a chain and having it filter packets are two different things. ``bfcli`` parses your chain, then ``libbpfilter`` converts it into a BPF program and loads it into the kernel. But the program won't filter anything until it's attached to its hook.

Loaded or attached?
-------------------

``chain load`` will load a chain into the kernel, without attaching it. ``chain attach`` will attach a loaded chain to its hook, using the hook options you provide. Why two steps? It allows you to prepare a chain in advance, and to only attach it when you need it.

``chain set`` does both: if the chain is defined with hook options it will be attached, otherwise it's only loaded. If a chain with the same name already exists, it's removed first, then the new chain is loaded. Hence, your traffic is not filtered for a short time, and if the new chain fails to load or attach, the previous one is not restored.

What happens once ``bfcli`` exits? Nothing: there is no daemon. Each chain has a directory in the BPF filesystem (in ``/sys/fs/bpf/bpfilter`` by default), so your chains keep filtering, and that's where the next ``bfcli`` command will find them. An attached chain pins its BPF link as ``bf_link`` (and ``bf_link_extra`` for a Netfilter chain, which needs one link for IPv4 and one for IPv6), and a chain that is not attached pins its BPF program as ``bf_prog``. Nothing else is pinned: ``bfcli`` finds the program from the link, then the maps from the program. Two of these maps hold what ``bfcli`` needs to restore the chain: ``bf_ctx`` holds the chain's definition, and ``bf_hookopts`` holds the hook options of an attached chain, as the kernel doesn't report all of them for a link. This requires ``CAP_SYS_ADMIN`` in the initial user namespace: with ``--with-bpf-token`` in a user namespace, you can create a chain, but you can't read, update, or remove it.

This layout is not compatible with the previous one, which pinned the program, the links, and every map of a chain: ``bfcli`` can't read, update, or remove a chain created by an older version. Every command on such a chain fails with an error that names its directory, and ``ruleset flush`` skips it with a warning, so its program stays attached. ``ruleset set`` fails before removing any chain when it finds one of these chains. Before you upgrade, remove your chains with ``bfcli ruleset flush``, and create them again with the new version. If you have already upgraded, remove the chain's directory (``rm -r /sys/fs/bpf/bpfilter/$CHAIN``): the kernel detaches the chain once its pins are gone.

Replacing a chain
-----------------

If you want to replace a chain that is filtering traffic, ``chain set`` is not what you are looking for. ``chain update`` will atomically replace the existing chain with the new one: the chain stays attached, and every packet is processed by the old chain or by the new one (a packet can be processed by both for a Netfilter chain, see below). The new chain must use the same name and the same hook. Its hook options are ignored, and the counters are reset. If the new chain fails to load, the existing one is left unchanged. A Netfilter failure before the temporary-priority links are published also leaves the existing chain unchanged.

For an XDP, TC, or cgroup chain, the replacement is a single kernel operation on the pinned link: it either happens or it doesn't. This operation is ``BPF_LINK_UPDATE``, which replaces the program of an existing link. The kernel doesn't implement it for Netfilter links, so a Netfilter chain needs new links. ``bfcli`` attaches the new program at a temporary priority (the first free one among 16 candidates, preferring priorities above the chain's one and using lower priorities near ``INT_MAX``), pins both links, then publishes them over the old pins. Only then does it detach the old program. During this sequence a packet can be processed, and counted, by both programs.

The temporary-priority links commit the update. ``bfcli`` then attaches the new program at the chain's original priority and publishes those links with the same sequence. If this last attachment or publication fails, the update still succeeds at the temporary priority and prints a warning. ``chain get`` reports that effective priority.

A Netfilter chain has one link for IPv4 (``bf_link``) and one for IPv6 (``bf_link_extra``). Replacing both pins requires two filesystem operations. If ``bfcli`` is killed after it pins the new links but before the first operation, the old chain can be restored but both programs keep filtering. The next update replaces the temporary pins, and a flush removes them. If ``bfcli`` is killed between the two operations, the canonical pins can refer to different programs or priorities. Rename ``bf_link_extra_tmp`` to ``bf_link_extra`` in the chain's directory to complete the publication, then remove ``bf_link_tmp``.

A failed second filesystem operation rolls the first one back before the previous links are detached. If that rollback also fails, ``bfcli`` reports that the pins require manual recovery and explicitly detaches the rejected links. During the first publication, the old program keeps filtering. During the second publication, the new program keeps filtering at the temporary priority. In either case, the active program uses the backup ``bf_link_tmp`` and ``bf_link_extra`` pins. Move ``bf_link`` aside, rename ``bf_link_tmp`` to ``bf_link``, then remove the rejected link and ``bf_link_extra_tmp``.

If you want to modify the hook options, you will have to use ``chain set``. ``ruleset set`` behaves the same way for the whole ruleset: all the existing chains are removed, then the new ones are loaded. It's not atomic, and if one of the new chains fails to load or attach, no chain is left.

Updating a set
--------------

What if you only want to change the content of a named set? ``chain update-set`` will add or remove elements atomically and preserve the counters, and a running ``chain logs`` keeps printing the chain's log entries. ``bpfilter`` reuses unchanged set maps when possible. It rebuilds the updated set's map, including any hash sets that share its key format. It still reads and writes the full chain definition, so large unrelated sets can increase update time and memory use. A blocklist is a good example: the addresses change over time, but the rule using them and the hook the chain is attached to don't.

Removing a chain
----------------

``chain flush`` will detach, unload, and remove a chain. ``ruleset flush`` will do the same for all the chains. Keep in mind that deleting the file you used to define a chain won't remove the chain from the kernel: once loaded, a chain doesn't depend on its file anymore.

See :doc:`../how-to/update-chain`, :doc:`../how-to/update-blocklist`, and :doc:`../how-to/remove-chain` for step-by-step guides, or :doc:`../reference/bfcli` for the exact behavior and options of each command.
