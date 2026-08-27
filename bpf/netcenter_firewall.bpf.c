/*
 * NetCenter firewall socket-layer enforcement (M1).
 *
 * Loaded by netcenterd through aya with unpinned links (ADR-8): the daemon
 * holds the file descriptors, so a crash detaches every hook immediately
 * (fail-open).
 *
 * Programs:
 *   cgroup/connect4 / cgroup/connect6
 *     - L3/L4 block rules (global or app-scoped via cgroup id)
 *     - QUIC fallback drop: UDP/443 is denied while domain rules are active
 *       so browsers fall back to inspectable TCP/TLS (ADR-1)
 *   cgroup/sendmsg4 / cgroup/sendmsg6
 *     - the same decisions for unconnected UDP sockets, whose destination
 *       is supplied only to sendto()/sendmsg() and never reaches connect()
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/socket.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <sys/socket.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define NETCENTER_FIREWALL_BPF
#include "firewall_parser.h"

#define FIREWALL_FAMILY_INET 2
#define FIREWALL_FAMILY_INET6 10
#define FIREWALL_QUIC_PORT 443
#define FIREWALL_EVENT_REASON_L4_RULE 1
#define FIREWALL_EVENT_REASON_QUIC_FALLBACK 2
#define FIREWALL_EVENT_REASON_LEARNED_BLOCK 3
#define FIREWALL_EVENT_REASON_SNI_BLOCK 4
#define FIREWALL_EVENT_REASON_ECH_DROP 5
#define FIREWALL_EVENT_REASON_NO_SNI_STRICT 6
#define FIREWALL_EVENT_REASON_DEBUG 7
#define FIREWALL_RULE_FLAG_STRICT 0x01
#define FIREWALL_DNS_TTL_CAP_SECS 300
#define FIREWALL_MAX_SNI FP_MAX_SNI
#define FIREWALL_DOMAIN_SCOPE_BYTES 8
#define FIREWALL_TLS_INSPECTION_BYTES 4096
#define FIREWALL_VERDICT_BLOCK 0
#define FIREWALL_VERDICT_ALLOW 1

struct firewall_config {
    __u8 enabled;
    __u8 domain_rules_active;
    __u8 strict_global; /* legacy status byte; scope map is authoritative */
    __u8 debug;         /* emit an event on every inspected :443 session */
    __u8 _pad[4];
};

struct firewall_l4_key {
    __u64 cgroup_id; /* 0 = global */
    __u8 addr[16];   /* v4: first 4 bytes big endian, rest zero */
    __u16 port;      /* host byte order, 0 = any */
    __u8 family;
    __u8 _pad[5];
};

struct firewall_rule_verdict {
    __u32 rule_id;
    __u8 action; /* FIREWALL_VERDICT_* */
    __u8 flags;  /* bit 0 = STRICT (ADR-11) */
    __u8 _pad[2];
};

struct firewall_event {
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 rule_id;
    __u8 family;
    __u8 proto;
    __u8 reason;
    __u8 _pad;
    __u16 port;
    __u8 addr[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct firewall_config);
} firewall_config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, struct firewall_l4_key);
    __type(value, struct firewall_rule_verdict);
} firewall_l4_rules_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} firewall_events_map SEC(".maps");

/* Character-reversed LPM trie for domain rules (ADR-5). The first eight data
 * bytes scope a rule to a cgroup (zero means global); app and global lookups
 * are performed separately so an app rule can never leak across targets. */
struct domain_trie_key {
    __u32 prefix_len; /* bits */
    __u8 cgroup_id[FIREWALL_DOMAIN_SCOPE_BYTES];
    __u8 name[128];
};

struct domain_rule_verdict {
    __u32 rule_id;
    __u8 action; /* FIREWALL_VERDICT_* */
    __u8 flags;  /* bit 0 = STRICT (ADR-11) */
    __u8 _pad[2];
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 4096);
    __type(key, struct domain_trie_key);
    __type(value, struct domain_rule_verdict);
} domain_rules_map SEC(".maps");

struct domain_scope_value {
    __u8 active;
    __u8 strict;
    __u8 _pad[6];
};

/* Per-target fast path for QUIC/ECH/strict decisions that happen before a
 * hostname is available. Global scope (key zero) is evaluated as fallback. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct domain_scope_value);
} domain_scope_map SEC(".maps");

/* Short-lived IP verdicts learned after a matching TLS SNI. */
struct ip_cache_key {
    __u64 cgroup_id; /* zero = global */
    __u8 family;
    __u8 _pad[7];
    __u8 addr[16];
};

struct ip_cache_value {
    __u8 verdict;
    __u8 _pad[7];
    __u32 rule_id;
    __u64 expires_at_ktime;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct ip_cache_key);
    __type(value, struct ip_cache_value);
} ip_verdict_lru_map SEC(".maps");

static __always_inline int domain_key_verdict(
    struct domain_trie_key *key,
    __u32 key_len,
    __u64 cgroup_id,
    __u32 *rule_id_out)
{
    __builtin_memcpy(
        key->cgroup_id, &cgroup_id, FIREWALL_DOMAIN_SCOPE_BYTES);
    key->prefix_len = (FIREWALL_DOMAIN_SCOPE_BYTES + key_len) * 8;
    struct domain_rule_verdict *verdict =
        bpf_map_lookup_elem(&domain_rules_map, key);
    if (!verdict)
        return -1;
    *rule_id_out = verdict->rule_id;
    return verdict->action;
}

struct domain_reverse_ctx {
    const __u8 *dotted;
    struct domain_trie_key *key;
    __u32 dotted_len;
    __u32 failed;
};

static long reverse_domain_character(__u32 index, void *opaque)
{
    struct domain_reverse_ctx *ctx = opaque;
    if (index >= ctx->dotted_len)
        return 1;
    if (index >= FIREWALL_MAX_SNI) {
        ctx->failed = 1;
        return 1;
    }
    __u32 source = ctx->dotted_len - 1u - index;
    if (source >= FIREWALL_MAX_SNI) {
        ctx->failed = 1;
        return 1;
    }
    __u8 character = ctx->dotted[source];
    ctx->key->name[index] =
        (character >= 'A' && character <= 'Z') ? character + 32 : character;
    return 0;
}

/* Dotted SNI -> character-reversed LPM key.  Character reversal preserves
 * domain suffix ordering while avoiding nested label-copy loops in the
 * verifier.  Exact lookup keys end in NUL. */
__attribute__((noinline)) static int domain_rule_lookup_dotted(
    const __u8 *dotted,
    __u32 dotted_len,
    __u64 cgroup_id,
    __u32 *rule_id_out)
{
    struct domain_trie_key key = {};
    if (dotted_len == 0 || dotted_len > FIREWALL_MAX_SNI ||
        dotted_len + 1u > sizeof(key.name))
        return -1;
    struct domain_reverse_ctx reverse = {
        .dotted = dotted,
        .key = &key,
        .dotted_len = dotted_len,
        .failed = 0,
    };
    long iterations = bpf_loop(
        FIREWALL_MAX_SNI, reverse_domain_character, &reverse, 0);
    if (iterations < 0 || reverse.failed)
        return -1;
    key.name[dotted_len] = 0;
    int action = domain_key_verdict(
        &key, dotted_len + 1u, cgroup_id, rule_id_out);
    if (action != -1 || cgroup_id == 0)
        return action;
    return domain_key_verdict(&key, dotted_len + 1u, 0, rule_id_out);
}

static __always_inline int domain_scope_active(
    __u64 cgroup_id,
    __u8 *strict_out)
{
    __u8 active = 0;
    __u8 strict = 0;
    if (cgroup_id != 0) {
        struct domain_scope_value *app =
            bpf_map_lookup_elem(&domain_scope_map, &cgroup_id);
        if (app) {
            active |= app->active;
            strict |= app->strict;
        }
    }
    __u64 global_id = 0;
    struct domain_scope_value *global =
        bpf_map_lookup_elem(&domain_scope_map, &global_id);
    if (global) {
        active |= global->active;
        strict |= global->strict;
    }
    *strict_out = strict;
    return active != 0;
}

/* Timed LRU lookup (ADR-4): expired entries are a cache miss. */
static __always_inline int ip_cache_lookup_one(
    __u64 cgroup_id,
    __u8 family,
    const __u8 *addr,
    __u32 *rule_id_out)
{
    struct ip_cache_key key = {};
    key.cgroup_id = cgroup_id;
    key.family = family;
    __builtin_memcpy(key.addr, addr, 16);
    struct ip_cache_value *value =
        bpf_map_lookup_elem(&ip_verdict_lru_map, &key);
    if (!value)
        return -1;
    if (bpf_ktime_get_ns() > value->expires_at_ktime)
        return -1;
    *rule_id_out = value->rule_id;
    return value->verdict;
}

static __always_inline int ip_cache_lookup(
    __u64 cgroup_id,
    __u8 family,
    const __u8 *addr,
    __u32 *rule_id_out)
{
    int verdict = ip_cache_lookup_one(
        cgroup_id, family, addr, rule_id_out);
    if (verdict != -1 || cgroup_id == 0)
        return verdict;
    return ip_cache_lookup_one(0, family, addr, rule_id_out);
}

static __always_inline int lookup_rule(
    __u64 cgroup_id,
    __u8 family,
    const __u8 *addr,
    __u16 port,
    __u32 *rule_id_out)
{
    struct firewall_l4_key key = {};
    key.cgroup_id = cgroup_id;
    key.family = family;
    __builtin_memcpy(key.addr, addr, sizeof(key.addr));
    key.port = port;

    /* 1. exact address + port */
    struct firewall_rule_verdict *verdict =
        bpf_map_lookup_elem(&firewall_l4_rules_map, &key);
    if (verdict)
        goto hit;

    /* 2. exact address, any port */
    key.port = 0;
    verdict = bpf_map_lookup_elem(&firewall_l4_rules_map, &key);
    if (verdict)
        goto hit;

    /* 3. any address, any port (target-wide) */
    __builtin_memset(key.addr, 0, sizeof(key.addr));
    verdict = bpf_map_lookup_elem(&firewall_l4_rules_map, &key);
    if (verdict)
        goto hit;

    return -1;

hit:
    *rule_id_out = verdict->rule_id;
    return verdict->action;
}

static __always_inline int rule_action_for(
    __u64 cgroup_id,
    __u8 family,
    const __u8 *addr,
    __u16 port,
    __u32 *rule_id_out)
{
    /* App-scoped rules first, then global (cgroup_id = 0). */
    int action = lookup_rule(cgroup_id, family, addr, port, rule_id_out);
    if (action != -1)
        return action;
    return lookup_rule(0, family, addr, port, rule_id_out);
}

static __always_inline void emit_event(
    struct bpf_sock_addr *ctx,
    __u8 family,
    __u8 proto,
    __u16 port,
    const __u8 *addr,
    __u32 rule_id,
    __u8 reason)
{
    struct firewall_event *event = bpf_ringbuf_reserve(
        &firewall_events_map, sizeof(struct firewall_event), 0);
    if (!event)
        return;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event->timestamp_ns = bpf_ktime_get_ns();
    event->cgroup_id = bpf_get_current_cgroup_id();
    event->pid = pid_tgid >> 32;
    event->rule_id = rule_id;
    event->family = family;
    event->proto = proto;
    event->reason = reason;
    event->_pad = 0;
    event->port = port;
    __builtin_memcpy(event->addr, addr, 16);
    bpf_ringbuf_submit(event, 0);
}

static __always_inline void emit_event_generic(
    __u64 cgroup_id,
    __u32 pid,
    __u32 rule_id,
    __u8 family,
    __u8 proto,
    __u16 port,
    const __u8 *addr,
    __u8 reason)
{
    struct firewall_event *event = bpf_ringbuf_reserve(
        &firewall_events_map, sizeof(struct firewall_event), 0);
    if (!event)
        return;
    event->timestamp_ns = bpf_ktime_get_ns();
    event->cgroup_id = cgroup_id;
    event->pid = pid;
    event->rule_id = rule_id;
    event->family = family;
    event->proto = proto;
    event->reason = reason;
    event->_pad = 0;
    event->port = port;
    __builtin_memcpy(event->addr, addr, 16);
    bpf_ringbuf_submit(event, 0);
}

static __always_inline void ip_cache_write_block(
    __u64 cgroup_id,
    __u8 family,
    const __u8 *addr,
    __u32 rule_id,
    __u32 ttl_secs)
{
    struct ip_cache_key key = {};
    key.cgroup_id = cgroup_id;
    key.family = family;
    __builtin_memcpy(key.addr, addr, 16);
    struct ip_cache_value value = {};
    value.verdict = FIREWALL_VERDICT_BLOCK;
    value.rule_id = rule_id;
    __u64 ttl_ns = (__u64)ttl_secs * 1000000000ull;
    if (ttl_secs > FIREWALL_DNS_TTL_CAP_SECS)
        ttl_ns = (__u64)FIREWALL_DNS_TTL_CAP_SECS * 1000000000ull;
    value.expires_at_ktime = bpf_ktime_get_ns() + ttl_ns;
    bpf_map_update_elem(&ip_verdict_lru_map, &key, &value, BPF_ANY);
}

/* Shared L2/L3 parse: returns transport offset via *l4_out, or 0 to skip. */
static __always_inline int parse_to_transport(
    struct __sk_buff *skb,
    __u8 *family_out,
    void **transport_out,
    __u8 *proto_out,
    __u16 *dst_port_out,
    __u8 *addr_out)
{
    __u16 src_port = 0;
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    void *network = data;

    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) <= data_end)
            network = eth + 1;
    }
    if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) <= data_end)
            network = eth + 1;
    }

    if (skb->protocol == bpf_htons(ETH_P_IP) ||
        (skb->protocol != bpf_htons(ETH_P_IPV6) &&
         skb->protocol != bpf_htons(ETH_P_IP))) {
        struct iphdr *ip = network;
        if ((void *)(ip + 1) > data_end)
            return 0;
        if (ip->version != 4 || ip->ihl < 5)
            return 0;
        if (ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP)
            return 0;
        void *transport = (void *)ip + ip->ihl * 4;
        if (transport > data_end)
            return 0;
        *family_out = FIREWALL_FAMILY_INET;
        *proto_out = ip->protocol;
        __builtin_memcpy(addr_out, &ip->daddr, 4);
        if (ip->protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = transport;
            if ((void *)(tcp + 1) > data_end)
                return 0;
            *dst_port_out = bpf_ntohs(tcp->dest);
            src_port = bpf_ntohs(tcp->source);
            *transport_out = (void *)tcp + tcp->doff * 4;
        } else {
            struct udphdr *udp = transport;
            if ((void *)(udp + 1) > data_end)
                return 0;
            *dst_port_out = bpf_ntohs(udp->dest);
            src_port = bpf_ntohs(udp->source);
            *transport_out = (void *)(udp + 1);
        }
        (void)src_port;
        return 1;
    }

    if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = network;
        if ((void *)(ip + 1) > data_end)
            return 0;
        if (ip->version != 6)
            return 0;
        if (ip->nexthdr != IPPROTO_TCP && ip->nexthdr != IPPROTO_UDP)
            return 0;
        void *transport = (void *)(ip + 1);
        if (transport > data_end)
            return 0;
        *family_out = FIREWALL_FAMILY_INET6;
        *proto_out = ip->nexthdr;
        __builtin_memcpy(addr_out, &ip->daddr, 16);
        if (ip->nexthdr == IPPROTO_TCP) {
            struct tcphdr *tcp = transport;
            if ((void *)(tcp + 1) > data_end)
                return 0;
            *dst_port_out = bpf_ntohs(tcp->dest);
            src_port = bpf_ntohs(tcp->source);
            *transport_out = (void *)tcp + tcp->doff * 4;
        } else {
            struct udphdr *udp = transport;
            if ((void *)(udp + 1) > data_end)
                return 0;
            *dst_port_out = bpf_ntohs(udp->dest);
            src_port = bpf_ntohs(udp->source);
            *transport_out = (void *)(udp + 1);
        }
        (void)src_port;
        return 1;
    }
    return 0;
}

static __always_inline int firewall_decide(
    struct bpf_sock_addr *ctx,
    __u8 family,
    const __u8 *addr,
    __u16 port,
    __u8 proto)
{
    __u32 key = 0;
    struct firewall_config *config =
        bpf_map_lookup_elem(&firewall_config_map, &key);
    if (!config || !config->enabled)
        return 1;

    if (ctx->type != SOCK_STREAM && ctx->type != SOCK_DGRAM)
        return 1;

    __u64 cgroup_id = bpf_get_current_cgroup_id();

    __u8 effective_proto = proto;
    if (effective_proto == 0) {
        effective_proto =
            ctx->type == SOCK_DGRAM ? IPPROTO_UDP : IPPROTO_TCP;
    }

    /* Learned verdicts from DNS snooping (ADR-9) deny at connect time. */
    __u32 learned_rule_id = 0;
    if (ip_cache_lookup(cgroup_id, family, addr, &learned_rule_id) ==
        FIREWALL_VERDICT_BLOCK) {
        emit_event(
            ctx, family, effective_proto, port, addr, learned_rule_id,
            FIREWALL_EVENT_REASON_LEARNED_BLOCK);
        return 0;
    }

    /* ADR-1: force QUIC back to TCP while domain rules exist. */
    __u8 strict = 0;
    if (effective_proto == IPPROTO_UDP && port == FIREWALL_QUIC_PORT &&
        domain_scope_active(cgroup_id, &strict)) {
        emit_event(
            ctx, family, effective_proto, port, addr, 0,
            FIREWALL_EVENT_REASON_QUIC_FALLBACK);
        return 0;
    }

    __u32 rule_id = 0;
    int action = rule_action_for(
        cgroup_id, family, addr, port, &rule_id);
    if (action == FIREWALL_VERDICT_BLOCK) {
        emit_event(
            ctx, family, effective_proto, port, addr, rule_id,
            FIREWALL_EVENT_REASON_L4_RULE);
        return 0;
    }

    return 1;
}

SEC("cgroup/connect4")
int firewall_connect4(struct bpf_sock_addr *ctx)
{
    __u8 addr[16] = {};
    __builtin_memcpy(addr, &ctx->user_ip4, sizeof(ctx->user_ip4));
    __u16 port = bpf_ntohs((__be16)ctx->user_port);
    return firewall_decide(
        ctx, FIREWALL_FAMILY_INET, addr, port, ctx->protocol);
}

SEC("cgroup/connect6")
int firewall_connect6(struct bpf_sock_addr *ctx)
{
    __u8 addr[16] = {};
    __builtin_memcpy(addr, ctx->user_ip6, sizeof(ctx->user_ip6));
    __u16 port = bpf_ntohs((__be16)ctx->user_port);
    return firewall_decide(
        ctx, FIREWALL_FAMILY_INET6, addr, port, ctx->protocol);
}

/* M6: connect hooks never see destinations passed directly to sendto() or
 * sendmsg() on an unconnected UDP socket.  Cgroup UDP sendmsg hooks expose
 * that per-message destination through the same bpf_sock_addr layout, so
 * they deliberately share firewall_decide() with connect4/connect6. */
SEC("cgroup/sendmsg4")
int firewall_sendmsg4(struct bpf_sock_addr *ctx)
{
    __u8 addr[16] = {};
    __builtin_memcpy(addr, &ctx->user_ip4, sizeof(ctx->user_ip4));
    __u16 port = bpf_ntohs((__be16)ctx->user_port);
    return firewall_decide(
        ctx, FIREWALL_FAMILY_INET, addr, port, IPPROTO_UDP);
}

SEC("cgroup/sendmsg6")
int firewall_sendmsg6(struct bpf_sock_addr *ctx)
{
    __u8 addr[16] = {};
    __builtin_memcpy(addr, ctx->user_ip6, sizeof(ctx->user_ip6));
    __u16 port = bpf_ntohs((__be16)ctx->user_port);
    return firewall_decide(
        ctx, FIREWALL_FAMILY_INET6, addr, port, IPPROTO_UDP);
}

/* ------------------ TC egress: SNI filter (ADR-3/5/6) --------------------
 * Section `classifier` is aya's accepted name for BPF_PROG_TYPE_SCHED_CLS;
 * the direction (egress/ingress) is chosen by the userspace attach. */
SEC("classifier")
int firewall_sni_filter(struct __sk_buff *skb)
{
    __u32 config_key = 0;
    struct firewall_config *config =
        bpf_map_lookup_elem(&firewall_config_map, &config_key);
    if (!config || !config->enabled || !config->domain_rules_active)
        return TC_ACT_PIPE;

    __u64 cgroup_id = bpf_skb_cgroup_id(skb);
    __u8 strict = 0;
    if (!domain_scope_active(cgroup_id, &strict))
        return TC_ACT_PIPE;

    __u8 family = 0;
    __u8 proto = 0;
    __u16 dst_port = 0;
    __u8 addr[16] = {};
    void *payload = NULL;
    int transported = parse_to_transport(
        skb, &family, &payload, &proto, &dst_port, addr);
    if (config->debug) {
        emit_event_generic(
            cgroup_id,
            bpf_get_current_pid_tgid() >> 32,
            (__u32)(transported ? 1 : 0), family, proto, dst_port, addr,
            FIREWALL_EVENT_REASON_DEBUG);
    }
    if (!transported)
        return TC_ACT_PIPE;
    if (proto != IPPROTO_TCP || dst_port != 443)
        return TC_ACT_PIPE;

    void *data_end = (void *)(long)skb->data_end;
    if (payload > data_end)
        return TC_ACT_PIPE;
    __u32 payload_offset =
        (__u32)((const __u8 *)payload - (const __u8 *)(long)skb->data);
    /* skb->data_end only describes the directly accessible linear window.
     * ClientHellos are often GSO/non-linear skbs; FP_LOAD uses
     * bpf_skb_load_bytes and can safely read the complete skb. */
    if (payload_offset >= skb->len)
        return TC_ACT_PIPE;
    __u32 payload_len = skb->len - payload_offset;
    if (payload_len > FIREWALL_TLS_INSPECTION_BYTES)
        payload_len = FIREWALL_TLS_INSPECTION_BYTES;
    __u8 sni[FIREWALL_MAX_SNI] = {};
    __u32 sni_len = 0;
    int parsed = parse_clienthello_sni(
        (void *)skb,
        payload_offset,
        payload_len,
        sni,
        &sni_len);

    if (parsed == FP_ECH_PRESENT) {
        /* ECH still carries a public outer SNI. Enforce a rule when that
         * visible name itself matches (for example *.microsoft.com), without
         * penalizing unrelated ECH connections. */
        __u32 outer_rule_id = 0;
        if (sni_len > 0 &&
            domain_rule_lookup_dotted(
                sni, sni_len, cgroup_id, &outer_rule_id) ==
                FIREWALL_VERDICT_BLOCK) {
            emit_event_generic(
                cgroup_id,
                bpf_get_current_pid_tgid() >> 32,
                outer_rule_id, family, proto, dst_port, addr,
                FIREWALL_EVENT_REASON_SNI_BLOCK);
            ip_cache_write_block(
                cgroup_id, family, addr, outer_rule_id,
                FIREWALL_DNS_TTL_CAP_SECS);
            return TC_ACT_SHOT;
        }
        /* A silent packet drop does not provide the ECH retry configuration
         * required by TLS and can cause repeated ClientHello retransmits.
         * Best-effort mode therefore fails open; strict mode treats ECH as
         * intentionally uninspectable TLS and closes the connection. */
        if (strict) {
            emit_event_generic(
                cgroup_id,
                bpf_get_current_pid_tgid() >> 32,
                0, family, proto, dst_port, addr,
                FIREWALL_EVENT_REASON_ECH_DROP);
            return TC_ACT_SHOT;
        }
        return TC_ACT_PIPE;
    }

    if (parsed == FP_NO_SNI || parsed == FP_TRUNCATED) {
        /* ADR-11: strict mode is evaluated for this app plus global scope. */
        if (strict) {
            emit_event_generic(
                cgroup_id,
                bpf_get_current_pid_tgid() >> 32,
                0, family, proto, dst_port, addr,
                FIREWALL_EVENT_REASON_NO_SNI_STRICT);
            return TC_ACT_SHOT;
        }
        return TC_ACT_PIPE;
    }

    __u32 rule_id = 0;
    if (domain_rule_lookup_dotted(sni, sni_len, cgroup_id, &rule_id) ==
        FIREWALL_VERDICT_BLOCK) {
        emit_event_generic(
            cgroup_id,
            bpf_get_current_pid_tgid() >> 32,
            rule_id, family, proto, dst_port, addr,
            FIREWALL_EVENT_REASON_SNI_BLOCK);
        /* ADR-6: learn the verdict so reconnects die at connect(). */
        ip_cache_write_block(
            cgroup_id, family, addr, rule_id,
            FIREWALL_DNS_TTL_CAP_SECS);
        return TC_ACT_SHOT;
    }

    return TC_ACT_PIPE;
}

char _license[] SEC("license") = "GPL";
