/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 */

#include <linux/bpf.h>
#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/ipv6.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <stdbool.h>
#include <stddef.h>

#include "cgen/runtime.h"

/* Number of bytes of the transport header the quote must contain, after the
 * IPv6 header and its extension headers, as for ICMP. */
#define BF_ICMPV6_QUOTE_L4_LEN 8

/* The reply quotes as much of the original packet as fits in the minimum IPv6
 * MTU (RFC 4443 section 2.4 (c)), so at most 1280 - 40 - 8 bytes, as
 * icmp6_send() does. */
#define BF_ICMPV6_QUOTE_MAX_LEN 1232

#define BF_REJECT_HOP_LIMIT 64

/* ICMPv6 redirect message type (RFC 4861), missing from Linux UAPI headers. */
#define BF_ICMPV6_REDIRECT 137

static __always_inline __u16 bf_csum_fold(__s64 csum)
{
    __u32 sum = (__u32)csum;

    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);

    return (__u16)~sum;
}

static __always_inline bool bf_ip6_is_unicast(const struct in6_addr *addr)
{
    // Not multicast (ff00::/8)
    if (addr->s6_addr[0] == 0xff)
        return false;

    if (addr->s6_addr32[0] | addr->s6_addr32[1])
        return true;

    /* Not ::, loopback (::1), or IPv4-mapped (::ffff:0:0/96): RFC 4291
     * section 2.5.3 restricts the loopback address to a single node, and the
     * kernel drops packets from those addresses. */
    return addr->s6_addr32[2] != bpf_htonl(0xffff) &&
           (addr->s6_addr32[2] || bpf_ntohl(addr->s6_addr32[3]) > 1);
}

/**
 * @brief Reply to an IPv6 packet with an ICMPv6 error, in place.
 *
 * The reply quotes the original packet, up to 1232 bytes: it must contain the
 * IPv6 header, the extension headers, and the first 8 bytes of the transport
 * header, which the sender needs to find the socket the error is for. Its
 * addresses are the original addresses swapped.
 * No reply is sent to link-layer broadcast or multicast frames, to packets
 * from or to a loopback or non-unicast address, to fragments other than the
 * first, to ICMPv6 errors and redirect messages, or to malformed packets: they
 * are dropped.
 *
 * @pre The packet parser has run: `ctx->l4_offset` is the offset of the
 *      header following the extension headers it skipped, and
 *      `ctx->frag_offset` is the packet's fragment offset.
 *
 * @param ctx Runtime context of the program.
 * @param type ICMPv6 type of the reply.
 * @param code ICMPv6 code of the reply.
 * @param l4_proto L4 protocol of the packet, found by the packet parser.
 * @return `XDP_TX` if the packet has been replaced by the reply, `XDP_DROP`
 *         otherwise.
 */
int bf_xdp_reject_icmp6(struct bf_runtime *ctx, __u8 type, __u8 code,
                        __u16 l4_proto)
{
    struct xdp_md *xdp = ctx->arg;
    struct icmp6hdr icmp6h = {};
    struct ipv6hdr ip6h = {};
    struct ipv6hdr orig;
    __be32 pseudo_tail[2];
    __u8 last[8] = {};
    __u8 mac[ETH_ALEN];
    struct ethhdr eth;
    __u32 payload_len;
    __u32 quote_len;
    __u32 last_len;
    __s64 csum;

    if (bpf_xdp_load_bytes(xdp, 0, &eth, sizeof(eth)) ||
        bpf_xdp_load_bytes(xdp, ETH_HLEN, &orig, sizeof(orig)))
        return XDP_DROP;

    if (eth.h_proto != bpf_htons(ETH_P_IPV6) || eth.h_dest[0] & 1 ||
        eth.h_source[0] & 1)
        return XDP_DROP;

    payload_len = bpf_ntohs(orig.payload_len);
    if (orig.version != 6 ||
        ETH_HLEN + sizeof(orig) + payload_len > ctx->pkt_size)
        return XDP_DROP;

    if (ctx->frag_offset || !bf_ip6_is_unicast(&orig.saddr) ||
        !bf_ip6_is_unicast(&orig.daddr))
        return XDP_DROP;

    // RFC 4443 section 2.4 (e): no reply to ICMPv6 errors and redirects
    if (l4_proto == IPPROTO_ICMPV6) {
        __u8 icmp6_type;

        if (bpf_xdp_load_bytes(xdp, ctx->l4_offset, &icmp6_type,
                               sizeof(icmp6_type)) ||
            !(icmp6_type & ICMPV6_INFOMSG_MASK) ||
            icmp6_type == BF_ICMPV6_REDIRECT)
            return XDP_DROP;
    }

    // The quote must contain the first bytes of the transport header
    quote_len = ctx->l4_offset - ETH_HLEN + BF_ICMPV6_QUOTE_L4_LEN;
    if (quote_len > sizeof(orig) + payload_len ||
        quote_len > BF_ICMPV6_QUOTE_MAX_LEN)
        return XDP_DROP;

    // Quote the whole packet, without its link-layer padding, if it fits
    quote_len = sizeof(orig) + payload_len;
    if (quote_len > BF_ICMPV6_QUOTE_MAX_LEN)
        quote_len = BF_ICMPV6_QUOTE_MAX_LEN;

    __builtin_memcpy(mac, eth.h_dest, ETH_ALEN);
    __builtin_memcpy(eth.h_dest, eth.h_source, ETH_ALEN);
    __builtin_memcpy(eth.h_source, mac, ETH_ALEN);

    ip6h.version = 6;
    ip6h.payload_len = bpf_htons(sizeof(icmp6h) + quote_len);
    ip6h.nexthdr = IPPROTO_ICMPV6;
    ip6h.hop_limit = BF_REJECT_HOP_LIMIT;
    ip6h.saddr = orig.daddr;
    ip6h.daddr = orig.saddr;

    /* The ICMPv6 checksum covers the pseudo-header (addresses, length, and
     * next header), the ICMPv6 header, and the quote. */
    pseudo_tail[0] = bpf_htonl(sizeof(icmp6h) + quote_len);
    pseudo_tail[1] = bpf_htonl(IPPROTO_ICMPV6);
    icmp6h.icmp6_type = type;
    icmp6h.icmp6_code = code;
    csum = bpf_csum_diff(NULL, 0, (__be32 *)&ip6h.saddr,
                         sizeof(ip6h.saddr) + sizeof(ip6h.daddr), 0);
    csum = bpf_csum_diff(NULL, 0, pseudo_tail, sizeof(pseudo_tail), csum);
    csum = bpf_csum_diff(NULL, 0, (__be32 *)&icmp6h, sizeof(icmp6h), csum);

    /* Sum the quote by 8-byte chunks. The last chunk has 1 to 8 bytes: it is
     * padded with zeros, which doesn't change the sum. */
    last_len = ((quote_len - 1) & 7) + 1;
    for (__u32 i = 0;
         i < BF_ICMPV6_QUOTE_MAX_LEN / 8 && i * 8 + last_len < quote_len; ++i) {
        __be32 chunk[2];

        if (bpf_xdp_load_bytes(xdp, ETH_HLEN + i * 8, chunk, sizeof(chunk)))
            return XDP_DROP;

        csum = bpf_csum_diff(NULL, 0, chunk, sizeof(chunk), csum);
    }

    if (bpf_xdp_load_bytes(xdp, ETH_HLEN + quote_len - last_len, last,
                           last_len))
        return XDP_DROP;

    csum = bpf_csum_diff(NULL, 0, (__be32 *)last, sizeof(last), csum);
    icmp6h.icmp6_cksum = bf_csum_fold(csum);

    /* Make room for the new IPv6 and ICMPv6 headers in front of the original
     * IPv6 header, which becomes the start of the quote, then cut the packet
     * after the quote. */
    if (bpf_xdp_adjust_head(xdp, -(int)(sizeof(ip6h) + sizeof(icmp6h))))
        return XDP_DROP;

    if (bpf_xdp_adjust_tail(
            xdp, (int)(ETH_HLEN + sizeof(ip6h) + sizeof(icmp6h) + quote_len) -
                     (int)bpf_xdp_get_buff_len(xdp)))
        return XDP_DROP;

    if (bpf_xdp_store_bytes(xdp, 0, &eth, sizeof(eth)) ||
        bpf_xdp_store_bytes(xdp, ETH_HLEN, &ip6h, sizeof(ip6h)) ||
        bpf_xdp_store_bytes(xdp, ETH_HLEN + sizeof(ip6h), &icmp6h,
                            sizeof(icmp6h)))
        return XDP_DROP;

    return XDP_TX;
}
