/*
 * Pure, dependency-free parsers for the NetCenter firewall eBPF programs.
 *
 * Everything here works on plain (ptr, len) buffers with strict bounds
 * checks so the same source compiles both inside the BPF verifier context
 * (direct packet access) and natively for fixture tests
 * (bpf/tests/parser_test.c, `just test-bpf-firewall-parser`).
 */
#ifndef NETCENTER_FIREWALL_PARSER_H
#define NETCENTER_FIREWALL_PARSER_H

#include <stdint.h>

#define FP_OK 0
#define FP_NOT_CLIENTHELLO 1
#define FP_TRUNCATED 2
#define FP_NO_SNI 3
#define FP_SNI_FOUND 4
#define FP_ECH_PRESENT 5

#define FP_MAX_SNI 128
#define FP_EXT_ECH 0xfe0d
#define FP_EXT_SNI 0x0000

/*
 * All packet reads go through FP_LOAD: inside the BPF context this is
 * bpf_skb_load_bytes (scalar offsets, no packet-pointer tracking — the
 * verifier rejects variable-offset packet reads and invalidates pointers
 * that were spilled or produced inside loops). In the native test build the
 * same code copies from a plain buffer, so both contexts run identical
 * parser logic.
 */
#ifdef NETCENTER_FIREWALL_BPF
#define FP_LOAD(ctx, offset, buf, n) bpf_skb_load_bytes(ctx, offset, buf, n)
#else
static int fp_load_memcpy(
    const uint8_t *base, uint32_t offset, void *buf, uint32_t n)
{
    __builtin_memcpy(buf, base + offset, n);
    return 0;
}
#define FP_LOAD(ctx, offset, buf, n) fp_load_memcpy(ctx, offset, buf, n)
#endif

/*
 * Parses a TLS record payload and extracts the SNI host name of a
 * ClientHello. `ctx`/`payload_offset` address the first payload byte,
 * `payload_len` is its length. Returns FP_SNI_FOUND (name copied),
 * FP_ECH_PRESENT (outer SNI copied when present), FP_NO_SNI,
 * FP_NOT_CLIENTHELLO or FP_TRUNCATED.
 */
#ifdef NETCENTER_FIREWALL_BPF
struct fp_tls_extension_loop_ctx {
    void *packet_ctx;
    uint32_t pos;
    uint32_t extensions_end;
    uint32_t available_extensions_end;
    uint32_t ech_seen;
    uint32_t sni_found;
    uint32_t name_list_offset;
    uint32_t name_block_len;
    uint32_t truncated;
};

static long fp_scan_tls_extension(uint32_t index, void *opaque)
{
    struct fp_tls_extension_loop_ctx *loop = opaque;
    if (index >= 64u || loop->pos + 4u > loop->available_extensions_end)
        return 1;

    uint8_t ext_header[4] = {0, 0, 0, 0};
    if (FP_LOAD(loop->packet_ctx, loop->pos, ext_header, 4)) {
        loop->truncated = 1;
        return 1;
    }
    uint32_t ext_type = ((uint32_t)ext_header[0] << 8) | ext_header[1];
    uint32_t ext_len = ((uint32_t)ext_header[2] << 8) | ext_header[3];
    uint32_t ext_body = loop->pos + 4u;
    uint32_t ext_end = ext_body + ext_len;
    if (ext_end < ext_body || ext_end > loop->extensions_end) {
        loop->truncated = 1;
        return 1;
    }

    if (ext_type == FP_EXT_ECH)
        loop->ech_seen = 1;
    if (ext_end > loop->available_extensions_end)
        return 1;
    if (ext_type == FP_EXT_SNI && ext_len >= 5u && !loop->sni_found) {
        loop->name_list_offset = ext_body;
        loop->name_block_len = ext_len;
        loop->sni_found = 1;
    }
    loop->pos = ext_end;
    return 0;
}
#endif

static int parse_clienthello_sni(
    void *ctx,
    uint32_t payload_offset,
    uint32_t payload_len,
    uint8_t *sni_out,
    uint32_t *sni_len_out)
{
    const uint32_t off0 = payload_offset;
    const uint32_t end = payload_offset + payload_len;

    /* --- record layer: content-type, version, record length --- */
    if (end < off0 + 9u)
        return FP_TRUNCATED;
    uint8_t content_type = 0;
    if (FP_LOAD(ctx, off0, &content_type, 1))
        return FP_TRUNCATED;
    if (content_type != 0x16)
        return FP_NOT_CLIENTHELLO;
    uint8_t version[2] = {0, 0};
    if (FP_LOAD(ctx, off0 + 1, version, 2))
        return FP_TRUNCATED;
    if (version[0] != 0x03)
        return FP_NOT_CLIENTHELLO;
    uint8_t record_len_bytes[2] = {0, 0};
    if (FP_LOAD(ctx, off0 + 3, record_len_bytes, 2))
        return FP_TRUNCATED;
    uint32_t record_end = off0 + 5u +
                          (((uint32_t)record_len_bytes[0] << 8) |
                           record_len_bytes[1]);
    if (record_end < off0 + 5u)
        return FP_TRUNCATED;
    uint32_t available_record_end = record_end < end ? record_end : end;

    /* --- handshake header: type 0x01, 3-byte length --- */
    if (available_record_end < off0 + 9u)
        return FP_TRUNCATED;
    uint8_t handshake_type = 0;
    if (FP_LOAD(ctx, off0 + 5, &handshake_type, 1))
        return FP_TRUNCATED;
    if (handshake_type != 0x01)
        return FP_NOT_CLIENTHELLO;
    uint8_t handshake_len_bytes[3] = {0, 0, 0};
    if (FP_LOAD(ctx, off0 + 6, handshake_len_bytes, 3))
        return FP_TRUNCATED;
    uint32_t hello_start = off0 + 9u;
    uint32_t hello_end = hello_start +
                         (((uint32_t)handshake_len_bytes[0] << 16) |
                          ((uint32_t)handshake_len_bytes[1] << 8) |
                          handshake_len_bytes[2]);
    if (hello_end < hello_start)
        return FP_TRUNCATED;
    uint32_t available_hello_end = hello_end;
    if (available_hello_end > available_record_end)
        available_hello_end = available_record_end;

    /* --- legacy_version(2), client_random(32), session_id<TLV>, cipher_suites<TLV>,
     *     compression<TLV>, extensions<u16><TLVs> --- */
    uint32_t pos = hello_start + 2u + 32u;
    if (pos + 1u > available_hello_end)
        return FP_TRUNCATED;
    uint8_t session_id_len = 0;
    if (FP_LOAD(ctx, pos, &session_id_len, 1))
        return FP_TRUNCATED;
    pos += 1u + session_id_len;
    if (pos + 2u > available_hello_end)
        return FP_TRUNCATED;
    uint8_t cipher_len_bytes[2] = {0, 0};
    if (FP_LOAD(ctx, pos, cipher_len_bytes, 2))
        return FP_TRUNCATED;
    pos += 2u + (((uint32_t)cipher_len_bytes[0] << 8) | cipher_len_bytes[1]);
    if (pos + 1u > available_hello_end)
        return FP_TRUNCATED;
    uint8_t compression_len = 0;
    if (FP_LOAD(ctx, pos, &compression_len, 1))
        return FP_TRUNCATED;
    pos += 1u + compression_len;
    if (pos + 2u > available_hello_end)
        return FP_TRUNCATED;
    uint8_t extensions_len_bytes[2] = {0, 0};
    if (FP_LOAD(ctx, pos, extensions_len_bytes, 2))
        return FP_TRUNCATED;
    uint32_t extensions_len =
        ((uint32_t)extensions_len_bytes[0] << 8) | extensions_len_bytes[1];
    uint32_t extensions_end = pos + 2u + extensions_len;
    if (extensions_end < pos + 2u || extensions_end > hello_end)
        return FP_TRUNCATED;
    pos += 2u;
    uint32_t available_extensions_end = extensions_end;
    if (available_extensions_end > available_hello_end)
        available_extensions_end = available_hello_end;

    /* --- single bounded pass over the extensions --- */
    uint32_t ech_seen = 0;
    uint32_t sni_found = 0;
    uint32_t name_list_offset = 0;
    uint32_t name_block_len = 0;
#ifdef NETCENTER_FIREWALL_BPF
    struct fp_tls_extension_loop_ctx scan = {
        .packet_ctx = ctx,
        .pos = pos,
        .extensions_end = extensions_end,
        .available_extensions_end = available_extensions_end,
    };
    long iterations = bpf_loop(64u, fp_scan_tls_extension, &scan, 0);
    if (iterations < 0 || scan.truncated)
        return FP_TRUNCATED;
    ech_seen = scan.ech_seen;
    sni_found = scan.sni_found;
    name_list_offset = scan.name_list_offset;
    name_block_len = scan.name_block_len;
#else
#pragma clang loop unroll(disable)
    for (uint32_t i = 0; i < 64u; i++) {
        if (pos + 4u > available_extensions_end)
            break;
        uint8_t ext_header[4] = {0, 0, 0, 0};
        if (FP_LOAD(ctx, pos, ext_header, 4))
            return FP_TRUNCATED;
        uint32_t ext_type =
            ((uint32_t)ext_header[0] << 8) | ext_header[1];
        uint32_t ext_len =
            ((uint32_t)ext_header[2] << 8) | ext_header[3];
        uint32_t ext_body = pos + 4u;
        uint32_t ext_end = ext_body + ext_len;
        if (ext_end < ext_body || ext_end > extensions_end)
            return FP_TRUNCATED;

        if (ext_type == FP_EXT_ECH)
            ech_seen = 1;
        if (ext_end > available_extensions_end)
            break;
        if (ext_type == FP_EXT_SNI && ext_len >= 5u && !sni_found) {
            /* body: server_name_list_len(u16), type(u8)=0, name_len(u16),
             * name */
            name_list_offset = ext_body;
            name_block_len = ext_len;
            sni_found = 1;
        }
        pos = ext_end;
    }
#endif

    if (!sni_found || name_block_len < 5u) {
        if (ech_seen)
            return FP_ECH_PRESENT;
        if (available_extensions_end < extensions_end)
            return FP_TRUNCATED;
        return FP_NO_SNI;
    }

    /* --- extract the host name (second pass on the recorded region) --- */
    uint8_t name_meta[5] = {0, 0, 0, 0, 0};
    if (FP_LOAD(ctx, name_list_offset, name_meta, 5))
        return FP_TRUNCATED;
    if (name_meta[2] != 0x00)
        return FP_NO_SNI;
    uint32_t name_len = ((uint32_t)name_meta[3] << 8) | name_meta[4];
    if (name_len == 0u || name_len > FP_MAX_SNI ||
        5u + name_len > name_block_len)
        return FP_NO_SNI;
    if (FP_LOAD(ctx, name_list_offset + 5u, sni_out, name_len))
        return FP_TRUNCATED;
    *sni_len_out = name_len;
    return ech_seen ? FP_ECH_PRESENT : FP_SNI_FOUND;
}

/* ---------------- DNS response parsing (ADR-9) ---------------- */

#define FP_DNS_TYPE_A 1
#define FP_DNS_TYPE_AAAA 28
#define FP_DNS_MAX_ANSWERS 3
#define FP_DNS_MAX_NAME 96
#define FP_DNS_MAX_JUMPS 8
#define FP_DNS_MAX_LABELS 32

struct fp_dns_answer {
    uint8_t addr[16];
    uint8_t family; /* 2 = IPv4, 10 = IPv6 */
    uint32_t ttl;
};

/*
 * Copies a (possibly compressed) DNS name into `out_name` in dotted form
 * WITHOUT terminator, following at most
 * FP_DNS_MAX_JUMPS compression pointers. All reads go through FP_LOAD
 * (scalar offsets — verifier-safe). Returns the wire length or 0.
 */
static __always_inline uint32_t fp_parse_dns_name(
    void *ctx,
    uint32_t base,
    uint32_t total_len,
    uint32_t pos,
    uint8_t *out_name,
    uint32_t cap,
    uint32_t *end_pos)
{
    uint32_t written = 0;
    uint32_t jumps = 0;
    uint32_t labels = 0;
    uint32_t saved_end = 0;
    int jumped = 0;

    for (uint32_t guard = 0; guard < FP_DNS_MAX_LABELS + 2; guard++) {
        if (base + pos + 1 > total_len)
            return 0;
        /* Keep the loaded byte in a zero-initialized u32 so the verifier
         * applies the <= 63 bound to the same register later passed as the
         * bpf_skb_load_bytes length. */
        uint32_t length = 0;
        if (FP_LOAD(ctx, base + pos, &length, 1))
            return 0;
        if ((length & 0xC0) == 0xC0) {
            uint8_t pointer_bytes[2] = {0, 0};
            if (base + pos + 2 > total_len)
                return 0;
            if (FP_LOAD(ctx, base + pos + 1, pointer_bytes, 1))
                return 0;
            uint16_t pointer = (uint16_t)(((length & 0x3F) << 8) | pointer_bytes[0]);
            if (!jumped) {
                saved_end = pos + 2;
                jumped = 1;
            }
            if (++jumps > FP_DNS_MAX_JUMPS)
                return 0;
            pos = pointer;
            continue;
        }
        if (length == 0x00) {
            if (!jumped)
                saved_end = pos + 1;
            if (end_pos)
                *end_pos = saved_end;
            return written;
        }
        if ((length & 0xC0) != 0x00)
            return 0;
        if (length > 63)
            return 0;
        if (base + pos + 1u + length > total_len)
            return 0;
        if (++labels > FP_DNS_MAX_LABELS)
            return 0;

        if (written != 0) {
            if (written >= cap || written >= FP_DNS_MAX_NAME)
                return 0;
            out_name[written++] = '.';
        }

        /* Bound the stack offset itself before forming out_name + written.
         * A bound on written + length is mathematically sufficient, but the
         * BPF verifier does not propagate it back to `written`. */
        if (written >= cap || written >= FP_DNS_MAX_NAME)
            return 0;
        if (length > cap - written || length > FP_DNS_MAX_NAME - written)
            return 0;
        if (FP_LOAD(ctx, base + pos + 1, out_name + written, length))
            return 0;
        written += length;
        pos += 1u + length;
    }
    return 0;
}

/* Advances past a DNS name without following compression pointers.  For an
 * answer owner name only its encoded end position is needed; avoiding a
 * scratch output buffer both preserves the question name and reduces BPF
 * verifier state. */
static __always_inline uint32_t fp_skip_dns_name(
    void *ctx,
    uint32_t base,
    uint32_t total_len,
    uint32_t pos)
{
#pragma clang loop unroll(disable)
    for (uint32_t labels = 0; labels < FP_DNS_MAX_LABELS + 1; labels++) {
        if (base + pos + 1 > total_len)
            return 0;
        uint32_t length = 0;
        if (FP_LOAD(ctx, base + pos, &length, 1))
            return 0;
        if ((length & 0xC0) == 0xC0) {
            if (base + pos + 2 > total_len)
                return 0;
            return pos + 2;
        }
        if (length == 0)
            return pos + 1;
        if (length > 63 || base + pos + 1u + length > total_len)
            return 0;
        pos += 1u + length;
    }
    return 0;
}

static __always_inline int fp_parse_dns_answer(
    void *ctx,
    uint32_t base,
    uint32_t total_len,
    uint32_t *pos_io,
    struct fp_dns_answer *answers,
    uint32_t max_answers,
    uint32_t *collected_io)
{
    uint32_t pos = *pos_io;
    uint32_t after_name = fp_skip_dns_name(ctx, base, total_len, pos);
    if (after_name == 0)
        return 0;
    pos = after_name;
    if (base + pos + 10 > total_len)
        return 0;
    uint8_t fixed[10] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    if (FP_LOAD(ctx, base + pos, fixed, 10))
        return 0;
    uint16_t type = (uint16_t)((fixed[0] << 8) | fixed[1]);
    uint32_t ttl = ((uint32_t)fixed[4] << 24) |
                   ((uint32_t)fixed[5] << 16) |
                   ((uint32_t)fixed[6] << 8) | fixed[7];
    uint16_t rdlen = (uint16_t)((fixed[8] << 8) | fixed[9]);
    pos += 10;
    if (base + pos + rdlen > total_len)
        return 0;

    uint32_t collected = *collected_io;
    if ((type == FP_DNS_TYPE_A && rdlen == 4) ||
        (type == FP_DNS_TYPE_AAAA && rdlen == 16)) {
        if (collected >= max_answers || collected >= FP_DNS_MAX_ANSWERS)
            return 0;
        uint32_t address_len = type == FP_DNS_TYPE_A ? 4 : 16;
        if (FP_LOAD(ctx, base + pos, answers[collected].addr, address_len))
            return 0;
        if (address_len == 4) {
#pragma clang loop unroll(full)
            for (uint8_t j = 4; j < 16; j++)
                answers[collected].addr[j] = 0;
            answers[collected].family = 2;
        } else {
            answers[collected].family = 10;
        }
        answers[collected].ttl = ttl;
        *collected_io = collected + 1;
    }
    *pos_io = pos + rdlen;
    return 1;
}

#ifdef NETCENTER_FIREWALL_BPF
struct fp_dns_answer_loop_ctx {
    void *packet_ctx;
    struct fp_dns_answer *answers;
    uint32_t base;
    uint32_t total_len;
    uint32_t pos;
    uint32_t ancount;
    uint32_t max_answers;
    uint32_t collected;
    uint32_t failed;
};

static long fp_parse_dns_answer_callback(uint32_t index, void *opaque)
{
    struct fp_dns_answer_loop_ctx *loop = opaque;
    if (index >= loop->ancount || loop->collected >= loop->max_answers)
        return 1;
    if (!fp_parse_dns_answer(
            loop->packet_ctx,
            loop->base,
            loop->total_len,
            &loop->pos,
            loop->answers,
            loop->max_answers,
            &loop->collected)) {
        loop->failed = 1;
        return 1;
    }
    return 0;
}
#endif

/*
 * Parses a DNS response and extracts the question name plus up to
 * FP_DNS_MAX_ANSWERS A/AAAA addresses. Returns 1 on success, 0 otherwise.
 */
static int parse_dns_response(
    void *ctx,
    uint32_t base,
    uint32_t total_len,
    uint8_t *qname,          /* dotted, without terminator */
    uint32_t qname_cap,
    uint32_t *qname_len,
    struct fp_dns_answer *answers,
    uint32_t max_answers,
    uint32_t *answer_count)
{
    if (total_len < 12 || max_answers > FP_DNS_MAX_ANSWERS)
        return 0;
    uint8_t flags[2] = {0, 0};
    if (FP_LOAD(ctx, base + 2, flags, 2))
        return 0;
    if (!(flags[0] & 0x80))
        return 0; /* not a response */
    uint8_t counts[4] = {0, 0, 0, 0};
    if (FP_LOAD(ctx, base + 4, counts, 4))
        return 0;
    uint16_t qdcount = (uint16_t)((counts[0] << 8) | counts[1]);
    uint16_t ancount = (uint16_t)((counts[2] << 8) | counts[3]);
    if (qdcount == 0)
        return 0;

    uint32_t pos = 12;
    uint32_t parsed = fp_parse_dns_name(
        ctx, base, total_len, pos, qname, qname_cap, &pos);
    if (parsed == 0 || parsed > qname_cap)
        return 0;
    *qname_len = parsed;
    if (base + pos + 4 > total_len)
        return 0;
    pos += 4; /* qtype + qclass */

    uint32_t collected = 0;
#ifdef NETCENTER_FIREWALL_BPF
    struct fp_dns_answer_loop_ctx loop = {
        .packet_ctx = ctx,
        .answers = answers,
        .base = base,
        .total_len = total_len,
        .pos = pos,
        .ancount = ancount,
        .max_answers = max_answers,
        .collected = 0,
        .failed = 0,
    };
    long iterations =
        bpf_loop(32, fp_parse_dns_answer_callback, &loop, 0);
    if (iterations < 0 || loop.failed)
        return 0;
    collected = loop.collected;
#else
#pragma clang loop unroll(disable)
    for (uint32_t i = 0; i < 32 && collected < max_answers && i < ancount; i++) {
        if (!fp_parse_dns_answer(
                ctx, base, total_len, &pos, answers, max_answers, &collected))
            return 0;
    }
#endif
    *answer_count = collected;
    return 1;
}

#endif
