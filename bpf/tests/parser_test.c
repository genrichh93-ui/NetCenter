/*
 * Native fixture tests for the firewall parsers (same source as the BPF
 * programs). Run with `just test-bpf-firewall-parser`.
 */
#include "../firewall_parser.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

#define CHECK(condition, message)                                              \
    do {                                                                       \
        if (!(condition)) {                                                    \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, message);           \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static void build_clienthello(
    uint8_t *buffer,
    uint32_t *len,
    const char *sni,
    int add_ech,
    uint32_t padding_to)
{
    uint32_t pos = 0;
    buffer[pos++] = 0x16; /* handshake record */
    buffer[pos++] = 0x03;
    buffer[pos++] = 0x01; /* TLS 1.0 legacy */
    uint16_t record_len_pos = pos;
    buffer[pos++] = 0x00;
    buffer[pos++] = 0x00; /* record length placeholder */
    buffer[pos++] = 0x01; /* ClientHello */
    uint16_t handshake_len_pos = pos;
    buffer[pos++] = 0x00;
    buffer[pos++] = 0x00;
    buffer[pos++] = 0x00; /* handshake length placeholder */
    uint32_t handshake_start = pos;

    /* legacy_version (TLS 1.2 for modern TLS 1.3 ClientHellos) */
    buffer[pos++] = 0x03;
    buffer[pos++] = 0x03;
    /* client_random */
    for (int i = 0; i < 32; i++)
        buffer[pos++] = (uint8_t)i;
    /* session id */
    buffer[pos++] = 0x00;
    /* cipher suites */
    buffer[pos++] = 0x00;
    buffer[pos++] = 0x02;
    buffer[pos++] = 0x13;
    buffer[pos++] = 0x01;
    /* compression */
    buffer[pos++] = 0x01;
    buffer[pos++] = 0x00;

    uint16_t extensions_len_pos = pos;
    buffer[pos++] = 0x00;
    buffer[pos++] = 0x00; /* extensions length placeholder */
    uint32_t extensions_start = pos;

    if (add_ech) {
        buffer[pos++] = 0xfe;
        buffer[pos++] = 0x0d;
        buffer[pos++] = 0x00;
        buffer[pos++] = 0x04;
        buffer[pos++] = 0xde;
        buffer[pos++] = 0xad;
        buffer[pos++] = 0xbe;
        buffer[pos++] = 0xef;
    }

    if (sni) {
        uint32_t sni_len = strlen(sni);
        uint16_t ext_len = (uint16_t)(sni_len + 5);
        buffer[pos++] = 0x00;
        buffer[pos++] = 0x00; /* server_name */
        buffer[pos++] = (uint8_t)(ext_len >> 8);
        buffer[pos++] = (uint8_t)ext_len;
        uint16_t list_len = (uint16_t)(sni_len + 3);
        buffer[pos++] = (uint8_t)(list_len >> 8);
        buffer[pos++] = (uint8_t)list_len;
        buffer[pos++] = 0x00; /* host_name */
        buffer[pos++] = (uint8_t)(sni_len >> 8);
        buffer[pos++] = (uint8_t)sni_len;
        memcpy(buffer + pos, sni, sni_len);
        pos += sni_len;
    }

    if (padding_to > pos) {
        /* padding extension to simulate post-quantum ClientHello sizes */
        uint32_t pad_len = padding_to - pos - 4;
        if (pad_len > 65535)
            pad_len = 65535;
        buffer[pos++] = 0x00;
        buffer[pos++] = 0x15; /* padding */
        buffer[pos++] = (uint8_t)(pad_len >> 8);
        buffer[pos++] = (uint8_t)pad_len;
        for (uint32_t i = 0; i < pad_len; i++)
            buffer[pos++] = 0x00;
    }

    uint16_t extensions_len = (uint16_t)(pos - extensions_start);
    buffer[extensions_len_pos] = (uint8_t)(extensions_len >> 8);
    buffer[extensions_len_pos + 1] = (uint8_t)extensions_len;
    uint32_t handshake_len = pos - handshake_start;
    buffer[handshake_len_pos] = (uint8_t)(handshake_len >> 16);
    buffer[handshake_len_pos + 1] = (uint8_t)(handshake_len >> 8);
    buffer[handshake_len_pos + 2] = (uint8_t)handshake_len;
    uint16_t record_len = (uint16_t)(pos - 5);
    buffer[record_len_pos] = (uint8_t)(record_len >> 8);
    buffer[record_len_pos + 1] = (uint8_t)record_len;
    *len = pos;
}

int main(void)
{
    uint8_t buffer[4096];
    uint32_t len = 0;
    uint8_t sni[FP_MAX_SNI];
    uint32_t sni_len = 0;

    /* 1. minimal ClientHello with SNI */
    build_clienthello(buffer, &len, "www.Example.com", 0, 0);
    int parsed = parse_clienthello_sni(buffer, 0, len, sni, &sni_len);
    CHECK(parsed == FP_SNI_FOUND, "minimal hello should yield SNI");
    CHECK(sni_len == 15, "sni length");
    CHECK(memcmp(sni, "www.Example.com", sni_len) == 0, "sni copied");

    /* 2. non-ClientHello record */
    buffer[0] = 0x17; /* application data */
    parsed = parse_clienthello_sni(buffer, 0, len, sni, &sni_len);
    CHECK(parsed == FP_NOT_CLIENTHELLO, "app data rejected");

    /* 3. truncated payload (fragmented second segment) -> miss */
    build_clienthello(buffer, &len, "www.Example.com", 0, 0);
    parsed = parse_clienthello_sni(buffer, 0, len / 2, sni, &sni_len);
    CHECK(parsed == FP_TRUNCATED, "truncated hello is a miss");

    /* 4. post-quantum sized ClientHello (~1.8 KB padding) */
    build_clienthello(buffer, &len, "nexusstream.de", 0, 1900);
    parsed = parse_clienthello_sni(buffer, 0, len, sni, &sni_len);
    CHECK(parsed == FP_SNI_FOUND, "pq-sized hello should yield SNI");
    CHECK(memcmp(sni, "nexusstream.de", sni_len) == 0 && sni_len == 14,
          "pq sni content");

    /* 4b. The first TCP segment already contains SNI, while padding makes
     * the declared TLS record larger than one MSS.  Domain enforcement must
     * not wait for the rest of an otherwise irrelevant padding extension. */
    parsed = parse_clienthello_sni(buffer, 0, 1460, sni, &sni_len);
    CHECK(parsed == FP_SNI_FOUND,
          "first-MSS window should yield an early SNI");
    CHECK(memcmp(sni, "nexusstream.de", sni_len) == 0 && sni_len == 14,
          "first-MSS sni content");

    /* 4c. Truncation before the SNI extension remains an undecidable miss. */
    parsed = parse_clienthello_sni(buffer, 0, 48, sni, &sni_len);
    CHECK(parsed == FP_TRUNCATED, "pre-SNI truncation is a miss");

    /* 5. ECH extension present */
    build_clienthello(buffer, &len, "cloudflare-ech.com", 1, 0);
    parsed = parse_clienthello_sni(buffer, 0, len, sni, &sni_len);
    CHECK(parsed == FP_ECH_PRESENT, "ech extension detected");
    CHECK(sni_len == 18 && memcmp(sni, "cloudflare-ech.com", sni_len) == 0,
          "ech outer sni copied for policy matching");

    /* 6. ClientHello without any SNI extension */
    build_clienthello(buffer, &len, NULL, 0, 0);
    parsed = parse_clienthello_sni(buffer, 0, len, sni, &sni_len);
    CHECK(parsed == FP_NO_SNI, "missing sni reported");

    /* 7. DNS response with compressed owner names + A/AAAA answers */
    uint8_t dns[512];
    uint32_t pos = 0;
    dns[pos++] = 0x12;
    dns[pos++] = 0x34; /* id */
    dns[pos++] = 0x81;
    dns[pos++] = 0x80; /* response, recursion */
    dns[pos++] = 0x00;
    dns[pos++] = 0x01; /* qdcount */
    dns[pos++] = 0x00;
    dns[pos++] = 0x02; /* ancount */
    dns[pos++] = 0x00;
    dns[pos++] = 0x00;
    dns[pos++] = 0x00;
    dns[pos++] = 0x00;
    /* question: www.nexusstream.de A */
    dns[pos++] = 3;
    memcpy(dns + pos, "www", 3);
    pos += 3;
    dns[pos++] = 11;
    memcpy(dns + pos, "nexusstream", 11);
    pos += 11;
    dns[pos++] = 2;
    memcpy(dns + pos, "de", 2);
    pos += 2;
    dns[pos++] = 0;
    dns[pos++] = 0;
    dns[pos++] = 1; /* type A */
    dns[pos++] = 0;
    dns[pos++] = 1; /* class IN */
    /* answer 1: pointer to question name, A, ttl 60, 157.180.38.44 */
    dns[pos++] = 0xc0;
    dns[pos++] = 12;
    dns[pos++] = 0x00;
    dns[pos++] = 1;
    dns[pos++] = 0x00;
    dns[pos++] = 1;
    dns[pos++] = 0x00;
    dns[pos++] = 0x00;
    dns[pos++] = 0x00;
    dns[pos++] = 60;
    dns[pos++] = 0x00;
    dns[pos++] = 4;
    dns[pos++] = 157;
    dns[pos++] = 180;
    dns[pos++] = 38;
    dns[pos++] = 44;
    /* answer 2: unrelated uncompressed owner.  Skipping it must not
     * overwrite the original question name returned to the caller. */
    dns[pos++] = 3;
    memcpy(dns + pos, "alt", 3);
    pos += 3;
    dns[pos++] = 7;
    memcpy(dns + pos, "example", 7);
    pos += 7;
    dns[pos++] = 3;
    memcpy(dns + pos, "com", 3);
    pos += 3;
    dns[pos++] = 0;
    dns[pos++] = 0x00;
    dns[pos++] = 28;
    dns[pos++] = 0x00;
    dns[pos++] = 1;
    dns[pos++] = 0x00;
    dns[pos++] = 0x00;
    dns[pos++] = 0x00;
    dns[pos++] = 120;
    dns[pos++] = 0x00;
    dns[pos++] = 16;
    for (int i = 0; i < 16; i++)
        dns[pos++] = (i == 0) ? 0x20 : (i == 1) ? 0x01 : 0;

    uint8_t qname[FP_DNS_MAX_NAME];
    uint32_t qname_len = 0;
    struct fp_dns_answer answers[FP_DNS_MAX_ANSWERS];
    uint32_t answer_count = 0;
    int ok = parse_dns_response(
        dns, 0, pos, qname, sizeof(qname), &qname_len, answers,
        FP_DNS_MAX_ANSWERS, &answer_count);
    CHECK(ok, "dns response parses");
    CHECK(answer_count == 2, "two answers collected");
    CHECK(qname_len == strlen("www.nexusstream.de"), "qname dotted length");
    CHECK(memcmp(qname, "www.nexusstream.de", qname_len) == 0,
          "qname preserved in dotted format");
    CHECK(answers[0].family == 2 && answers[0].ttl == 60, "A answer");
    CHECK(answers[0].addr[0] == 157 && answers[0].addr[3] == 44, "A address");
    CHECK(answers[1].family == 10 && answers[1].ttl == 120, "AAAA answer");
    CHECK(answers[1].addr[0] == 0x20 && answers[1].addr[1] == 0x01, "AAAA address");

    /* 8. query (not response) rejected */
    dns[2] = 0x01;
    ok = parse_dns_response(
        dns, 0, pos, qname, sizeof(qname), &qname_len, answers,
        FP_DNS_MAX_ANSWERS, &answer_count);
    CHECK(!ok, "queries rejected");

    if (failures == 0)
        printf("all firewall parser tests passed\n");
    return failures == 0 ? 0 : 1;
}
