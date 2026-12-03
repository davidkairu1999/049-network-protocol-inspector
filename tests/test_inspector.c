#include "inspector.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t cases, checks;
#define CHECK(expression) do { ++checks; if (!(expression)) { \
    fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expression); exit(1); \
} } while (0)

static void put16(uint8_t *p, uint16_t value, int little)
{
    p[little ? 0 : 1] = (uint8_t)value; p[little ? 1 : 0] = (uint8_t)(value >> 8);
}
static void put32(uint8_t *p, uint32_t value, int little)
{
    for (size_t i = 0; i < 4; ++i) p[little ? i : 3 - i] = (uint8_t)(value >> (8 * i));
}
static size_t global_header(uint8_t *buffer, int little, int nano)
{
    memset(buffer, 0, 24);
    put32(buffer, nano ? UINT32_C(0xa1b23c4d) : UINT32_C(0xa1b2c3d4), little);
    put16(buffer + 4, 2, little); put16(buffer + 6, 4, little);
    put32(buffer + 16, 65535, little); put32(buffer + 20, 1, little);
    return 24;
}
static size_t record(uint8_t *buffer, size_t offset, int little, const uint8_t *frame,
                     size_t captured, uint32_t original, uint32_t fraction)
{
    put32(buffer + offset, UINT32_MAX, little); put32(buffer + offset + 4, fraction, little);
    put32(buffer + offset + 8, (uint32_t)captured, little); put32(buffer + offset + 12, original, little);
    if (captured != 0) memcpy(buffer + offset + 16, frame, captured);
    return offset + 16 + captured;
}
static size_t packet(uint8_t *frame, uint8_t protocol, size_t ip_header, size_t payload)
{
    size_t length = 14 + ip_header + payload;
    memset(frame, 0, length);
    frame[0] = frame[6] = 2; frame[5] = 2; frame[11] = 1;
    put16(frame + 12, 0x0800, 0); frame[14] = (uint8_t)(0x40 | (ip_header / 4));
    put16(frame + 16, (uint16_t)(ip_header + payload), 0);
    put16(frame + 20, 0x4000, 0); frame[22] = 64; frame[23] = protocol;
    const uint8_t source[] = {198, 51, 100, 10}, destination[] = {203, 0, 113, 20};
    memcpy(frame + 26, source, 4); memcpy(frame + 30, destination, 4);
    if ((protocol == 6 && payload >= 20) || (protocol == 17 && payload >= 8)) {
        uint8_t *transport = frame + 14 + ip_header;
        put16(transport, 12000, 0); put16(transport + 2, protocol == 6 ? 443 : 53, 0);
        if (protocol == 6) { transport[12] = 0x50; transport[13] = 0x12; }
        else put16(transport + 4, (uint16_t)payload, 0);
    }
    return length;
}
typedef struct {
    size_t calls, last_end, counts[INSPECTOR_CLASS_COUNT];
    InspectorRecord first[8];
} Capture;
static void visit(const InspectorRecord *item, void *context)
{
    Capture *capture = context;
    CHECK(item->index == capture->calls);
    CHECK(item->offset == (capture->calls == 0 ? 24 : capture->last_end));
    CHECK((unsigned)item->packet.classification < INSPECTOR_CLASS_COUNT);
    CHECK(item->packet.reason != NULL);
    CHECK(item->captured_length <= item->original_length && item->captured_length <= INSPECTOR_MAX_CAPTURE);
    if (capture->calls < 8) capture->first[capture->calls] = *item;
    ++capture->calls; ++capture->counts[item->packet.classification];
    capture->last_end = item->offset + 16 + item->captured_length;
    if (item->packet.classification != INSPECTOR_TCP && item->packet.classification != INSPECTOR_UDP)
        CHECK(item->packet.source_port == 0 && item->packet.destination_port == 0);
}
static InspectorReport success(const uint8_t *data, size_t length, Capture *capture)
{
    InspectorReport report; InspectorError error;
    memset(capture, 0, sizeof(*capture));
    CHECK(inspector_parse(data, length, &report, visit, capture, &error) == INSPECTOR_OK);
    CHECK(error.result == INSPECTOR_OK && error.offset == 0 && error.reason != NULL);
    CHECK(report.records == capture->calls);
    size_t total = 0;
    for (size_t i = 0; i < INSPECTOR_CLASS_COUNT; ++i) {
        CHECK(report.counts[i] == capture->counts[i]); total += report.counts[i];
    }
    CHECK(total == report.records);
    return report;
}
static InspectorResult rejected(const uint8_t *data, size_t length)
{
    InspectorReport report, before; InspectorError error; Capture capture = {0};
    memset(&report, 0xa5, sizeof(report)); memcpy(&before, &report, sizeof(report));
    InspectorResult status = inspector_parse(data, length, &report, visit, &capture, &error);
    CHECK(status != INSPECTOR_OK && status == error.result);
    CHECK(error.offset <= length && error.reason != NULL);
    CHECK(capture.calls == 0 && memcmp(&report, &before, sizeof(report)) == 0);
    return status;
}
static InspectorPacket decode(const uint8_t *frame, size_t captured, uint32_t original, InspectorClass expected)
{
    InspectorPacket value = inspector_decode(frame, captured, original);
    CHECK(value.classification == expected && value.reason != NULL);
    return value;
}

static void four_formats_and_metadata(void)
{
    uint8_t tcp[128], udp[128], file[512];
    size_t tcp_length = packet(tcp, 6, 20, 20), udp_length = packet(udp, 17, 20, 8);
    for (int little = 0; little < 2; ++little) for (int nano = 0; nano < 2; ++nano) {
        size_t length = global_header(file, little, nano);
        put32(file + 8, UINT32_MAX, little); put32(file + 12, UINT32_MAX, little);
        uint32_t fraction = nano ? 999999999 : 999999;
        length = record(file, length, little, tcp, tcp_length, (uint32_t)tcp_length, fraction);
        length = record(file, length, little, udp, udp_length, (uint32_t)udp_length, 0);
        Capture capture; InspectorReport report = success(file, length, &capture);
        CHECK(report.little_endian == (little != 0) && report.nanoseconds == (nano != 0));
        CHECK(report.snaplen == 65535 && report.records == 2);
        CHECK(report.captured_bytes == tcp_length + udp_length && report.original_bytes == report.captured_bytes);
        CHECK(report.counts[INSPECTOR_TCP] == 1 && report.counts[INSPECTOR_UDP] == 1);
        CHECK(capture.first[0].seconds == UINT32_MAX && capture.first[0].fraction == fraction);
        InspectorPacket first = capture.first[0].packet, second = capture.first[1].packet;
        const uint8_t source[] = {198, 51, 100, 10}, destination[] = {203, 0, 113, 20};
        CHECK(first.ipv4 && first.ethertype == 0x0800 && first.ip_header_length == 20 && first.ip_total_length == 40);
        CHECK(memcmp(first.source, source, 4) == 0 && memcmp(first.destination, destination, 4) == 0);
        CHECK(first.ip_protocol == 6 && first.source_port == 12000 && first.destination_port == 443);
        CHECK(first.tcp_header_length == 20 && first.tcp_flags == 0x12);
        CHECK(second.ip_protocol == 17 && second.source_port == 12000 && second.destination_port == 53 && second.udp_length == 8);
        InspectorReport without_visitor;
        CHECK(inspector_parse(file, length, &without_visitor, NULL, NULL, NULL) == INSPECTOR_OK);
        CHECK(without_visitor.records == report.records && without_visitor.counts[INSPECTOR_TCP] == 1);
    }
}

static void options_padding_and_udp_logical_length(void)
{
    uint8_t frame[256]; size_t length = packet(frame, 6, 60, 60);
    memset(frame + 34, 0xff, 40); frame[14 + 60 + 12] = 0xf0;
    InspectorPacket result = decode(frame, length, (uint32_t)length, INSPECTOR_TCP);
    CHECK(result.ip_header_length == 60 && result.tcp_header_length == 60 && result.source_port == 12000);
    frame[24] = frame[25] = 0xff; /* Checksums are explicitly outside the parser's scope. */
    CHECK(inspector_decode(frame, length, (uint32_t)length).classification == INSPECTOR_TCP);
    length = packet(frame, 17, 20, 20); put16(frame + 38, 8, 0);
    memset(frame + 42, 0x49, 12);
    result = decode(frame, length, (uint32_t)length, INSPECTOR_UDP);
    CHECK(result.udp_length == 8);
    memset(frame + length, 0xee, 18);
    result = decode(frame, length + 18, (uint32_t)(length + 18), INSPECTOR_UDP);
    CHECK(result.ip_total_length == 40 && result.udp_length == 8);
}

static void ethernet_and_unsupported_protocols(void)
{
    uint8_t frame[128]; size_t length = packet(frame, 17, 20, 8);
    for (size_t captured = 0; captured < 14; ++captured) {
        decode(frame, captured, 14, INSPECTOR_TRUNCATED);
        decode(frame, captured, (uint32_t)captured, INSPECTOR_MALFORMED);
    }
    const uint16_t unsupported[] = {0, 0x0806, 0x8100, 0x86dd, 0xffff};
    for (size_t i = 0; i < sizeof(unsupported) / sizeof(unsupported[0]); ++i) {
        put16(frame + 12, unsupported[i], 0);
        InspectorPacket result = decode(frame, length, (uint32_t)length, INSPECTOR_UNSUPPORTED);
        CHECK(!result.ipv4 && result.ethertype == unsupported[i] && result.source_port == 0);
    }
    length = packet(frame, 1, 20, 8);
    InspectorPacket result = decode(frame, length, (uint32_t)length, INSPECTOR_UNSUPPORTED);
    CHECK(result.ipv4 && result.ip_protocol == 1 && result.source_port == 0);
    uint8_t file[64]; size_t file_length = global_header(file, 1, 0);
    file_length = record(file, file_length, 1, NULL, 0, 0, 0);
    file_length = record(file, file_length, 1, NULL, 0, 14, 0);
    Capture capture; InspectorReport report = success(file, file_length, &capture);
    CHECK(report.counts[INSPECTOR_MALFORMED] == 1 && report.counts[INSPECTOR_TRUNCATED] == 1);
    CHECK(capture.first[0].packet.classification == INSPECTOR_MALFORMED);
    CHECK(capture.first[1].packet.classification == INSPECTOR_TRUNCATED);
}

static void ipv4_boundaries_and_precedence(void)
{
    uint8_t frame[128]; size_t length = packet(frame, 17, 20, 8);
    for (size_t captured = 14; captured < 34; ++captured) {
        decode(frame, captured, (uint32_t)length, INSPECTOR_TRUNCATED);
        decode(frame, captured, (uint32_t)captured, INSPECTOR_MALFORMED);
    }
    frame[14] = 0x65; decode(frame, length, (uint32_t)length, INSPECTOR_MALFORMED);
    frame[14] = 0x44; decode(frame, length, (uint32_t)length, INSPECTOR_MALFORMED);
    frame[14] = 0x45; put16(frame + 16, 19, 0); decode(frame, length, (uint32_t)length, INSPECTOR_MALFORMED);
    put16(frame + 16, 29, 0); decode(frame, length, (uint32_t)length, INSPECTOR_MALFORMED);
    /* The same IP declaration is truncated with a large enough original length. */
    InspectorPacket result = decode(frame, length, (uint32_t)length + 1, INSPECTOR_TRUNCATED);
    CHECK(result.ipv4 && result.source_port == 0 && result.destination_port == 0);
    length = packet(frame, 17, 24, 8);
    result = decode(frame, 34, (uint32_t)length, INSPECTOR_TRUNCATED);
    CHECK(!result.ipv4);
    result = decode(frame, 38, (uint32_t)length, INSPECTOR_TRUNCATED);
    CHECK(result.ipv4 && result.ip_header_length == 24 && result.udp_length == 0);
    length = packet(frame, 6, 20, 30);
    result = decode(frame, 54, (uint32_t)length, INSPECTOR_TRUNCATED);
    CHECK(result.ipv4 && result.source_port == 0 && result.destination_port == 0 && result.tcp_header_length == 0);
}

static void transport_bounds(void)
{
    uint8_t frame[128];
    for (size_t payload = 0; payload < 20; ++payload) {
        size_t length = packet(frame, 6, 20, payload);
        decode(frame, length, (uint32_t)length, INSPECTOR_MALFORMED);
    }
    size_t length = packet(frame, 6, 20, 20);
    const uint8_t bad_offsets[] = {0, 0x40, 0x60, 0xf0};
    for (size_t i = 0; i < sizeof(bad_offsets); ++i) {
        frame[46] = bad_offsets[i];
        InspectorPacket result = decode(frame, length, (uint32_t)length, INSPECTOR_MALFORMED);
        CHECK(result.ipv4 && result.source_port == 0);
    }
    for (size_t payload = 0; payload < 8; ++payload) {
        length = packet(frame, 17, 20, payload);
        decode(frame, length, (uint32_t)length, INSPECTOR_MALFORMED);
    }
    length = packet(frame, 17, 20, 8);
    const uint16_t bad_lengths[] = {0, 1, 7, 9, 65535};
    for (size_t i = 0; i < sizeof(bad_lengths) / sizeof(bad_lengths[0]); ++i) {
        put16(frame + 38, bad_lengths[i], 0);
        InspectorPacket result = decode(frame, length, (uint32_t)length, INSPECTOR_MALFORMED);
        CHECK(result.source_port == 0 && result.udp_length == 0);
    }
}

static void fragments_stop_transport_and_truncation_wins(void)
{
    uint8_t frame[128]; size_t length = packet(frame, 6, 20, 1);
    const uint16_t fragments[] = {0x2000, 1, 0x3fff, 0x6000};
    for (size_t i = 0; i < sizeof(fragments) / sizeof(fragments[0]); ++i) {
        put16(frame + 20, fragments[i], 0);
        InspectorPacket result = decode(frame, length, (uint32_t)length, INSPECTOR_FRAGMENT);
        CHECK(result.ipv4 && result.source_port == 0 && result.tcp_header_length == 0);
        result = decode(frame, length - 1, (uint32_t)length, INSPECTOR_TRUNCATED);
        CHECK(result.ipv4 && result.source_port == 0);
    }
    length = packet(frame, 6, 20, 20);
    decode(frame, length, (uint32_t)length, INSPECTOR_TCP); /* DF alone is not fragmentation. */
}

static void global_container_rejections(void)
{
    uint8_t file[64], saved[64]; global_header(file, 1, 0); memcpy(saved, file, 24);
    for (size_t length = 0; length < 24; ++length) CHECK(rejected(file, length) == INSPECTOR_HEADER);
    file[0] ^= 0x80; CHECK(rejected(file, 24) == INSPECTOR_HEADER); memcpy(file, saved, 24);
    put16(file + 4, 3, 1); CHECK(rejected(file, 24) == INSPECTOR_HEADER); memcpy(file, saved, 24);
    put16(file + 6, 3, 1); CHECK(rejected(file, 24) == INSPECTOR_HEADER); memcpy(file, saved, 24);
    put32(file + 16, 0, 1); CHECK(rejected(file, 24) == INSPECTOR_HEADER); memcpy(file, saved, 24);
    const uint32_t links[] = {0, 101, UINT32_C(0x04000001)};
    for (size_t i = 0; i < sizeof(links) / sizeof(links[0]); ++i) {
        put32(file + 20, links[i], 1); CHECK(rejected(file, 24) == INSPECTOR_HEADER);
    }
    memcpy(file, saved, 24); put32(file + 16, UINT32_MAX, 1);
    Capture capture; InspectorReport report = success(file, 24, &capture);
    CHECK(report.records == 0 && report.snaplen == UINT32_MAX);
}

static void record_framing_and_timestamps(void)
{
    uint8_t frame[64], file[256], saved[256]; size_t frame_length = packet(frame, 17, 20, 8);
    for (int little = 0; little < 2; ++little) for (int nano = 0; nano < 2; ++nano) {
        size_t length = global_header(file, little, nano);
        length = record(file, length, little, frame, frame_length, (uint32_t)frame_length, 0);
        memcpy(saved, file, length);
        put32(file + 28, nano ? 1000000000 : 1000000, little);
        CHECK(rejected(file, length) == INSPECTOR_RECORD); memcpy(file, saved, length);
        put32(file + 36, (uint32_t)frame_length - 1, little);
        CHECK(rejected(file, length) == INSPECTOR_RECORD); memcpy(file, saved, length);
        put32(file + 16, (uint32_t)frame_length - 1, little);
        CHECK(rejected(file, length) == INSPECTOR_RECORD); memcpy(file, saved, length);
        put32(file + 32, (uint32_t)frame_length + 1, little); put32(file + 36, (uint32_t)frame_length + 1, little);
        CHECK(rejected(file, length) == INSPECTOR_RECORD); memcpy(file, saved, length);
        for (size_t extra = 1; extra < 16; ++extra) {
            memset(file + length, 0, extra); CHECK(rejected(file, length + extra) == INSPECTOR_RECORD);
        }
        memcpy(file, saved, length); put32(file + 36, UINT32_MAX, little);
        Capture capture; InspectorReport report = success(file, length, &capture);
        CHECK(report.original_bytes == UINT32_MAX && report.counts[INSPECTOR_UDP] == 1);
    }
}

static void every_prefix_and_transactional_callbacks(void)
{
    uint8_t frame[128], file[512], before[512];
    size_t frame_length = packet(frame, 6, 20, 20), length = global_header(file, 1, 0);
    size_t boundary = record(file, length, 1, frame, frame_length, (uint32_t)frame_length, 1);
    length = record(file, boundary, 1, frame, frame_length, (uint32_t)frame_length, 2);
    memcpy(before, file, length);
    for (size_t prefix = 0; prefix <= length; ++prefix) {
        if (prefix == 24 || prefix == boundary || prefix == length) {
            Capture capture; InspectorReport report = success(file, prefix, &capture);
            CHECK(report.records == (prefix == 24 ? 0 : prefix == boundary ? 1 : 2));
        } else rejected(file, prefix);
        CHECK(memcmp(file, before, length) == 0);
    }
    put32(file + boundary + 4, 1000000, 1);
    CHECK(rejected(file, length) == INSPECTOR_RECORD); /* No first-record callback escapes. */
}

static void classification_conservation(void)
{
    uint8_t frame[128], file[1024]; size_t length = global_header(file, 1, 0), bytes = 0, originals = 0;
    for (int kind = 0; kind < INSPECTOR_CLASS_COUNT; ++kind) {
        size_t captured = packet(frame, kind == INSPECTOR_TCP ? 6 : 17, 20, kind == INSPECTOR_TCP ? 20 : 8);
        uint32_t original = (uint32_t)captured;
        if (kind == INSPECTOR_FRAGMENT) put16(frame + 20, 1, 0);
        if (kind == INSPECTOR_UNSUPPORTED) put16(frame + 12, 0x86dd, 0);
        if (kind == INSPECTOR_TRUNCATED) --captured;
        if (kind == INSPECTOR_MALFORMED) put16(frame + 38, 7, 0);
        length = record(file, length, 1, frame, captured, original, 0);
        bytes += captured; originals += original;
    }
    Capture capture; InspectorReport report = success(file, length, &capture);
    CHECK(report.records == INSPECTOR_CLASS_COUNT && report.captured_bytes == bytes && report.original_bytes == originals);
    for (size_t i = 0; i < INSPECTOR_CLASS_COUNT; ++i) {
        CHECK(report.counts[i] == 1 && capture.first[i].packet.classification == (InspectorClass)i);
        CHECK(strcmp(inspector_class_name((InspectorClass)i), "UNKNOWN") != 0);
    }
}

static void exact_resource_limits(void)
{
    uint8_t *file = malloc((size_t)INSPECTOR_MAX_FILE + 1);
    uint8_t *frame = calloc(1, (size_t)INSPECTOR_MAX_CAPTURE + 1);
    CHECK(file != NULL && frame != NULL);
    size_t length = global_header(file, 1, 0);
    for (size_t i = 0; i < INSPECTOR_MAX_RECORDS; ++i) length = record(file, length, 1, frame, 14, 14, 0);
    Capture capture; InspectorReport report = success(file, length, &capture);
    CHECK(report.records == INSPECTOR_MAX_RECORDS);
    length = record(file, length, 1, frame, 14, 14, 0);
    CHECK(rejected(file, length) == INSPECTOR_LIMIT);
    length = global_header(file, 1, 0); put32(file + 16, UINT32_MAX, 1);
    length = record(file, length, 1, frame, INSPECTOR_MAX_CAPTURE, INSPECTOR_MAX_CAPTURE, 0);
    report = success(file, length, &capture); CHECK(report.captured_bytes == INSPECTOR_MAX_CAPTURE);
    length = global_header(file, 1, 0); put32(file + 16, UINT32_MAX, 1);
    length = record(file, length, 1, frame, (size_t)INSPECTOR_MAX_CAPTURE + 1, INSPECTOR_MAX_CAPTURE + 1, 0);
    CHECK(rejected(file, length) == INSPECTOR_LIMIT);
    length = global_header(file, 1, 0);
    while (length < INSPECTOR_MAX_FILE) {
        size_t remaining = INSPECTOR_MAX_FILE - length;
        CHECK(remaining >= 30);
        size_t captured = remaining - 16;
        if (captured > INSPECTOR_MAX_CAPTURE) captured = INSPECTOR_MAX_CAPTURE;
        length = record(file, length, 1, frame, captured, (uint32_t)captured, 0);
    }
    CHECK(length == INSPECTOR_MAX_FILE);
    report = success(file, length, &capture); CHECK(report.records <= INSPECTOR_MAX_RECORDS);
    file[length] = 0; CHECK(rejected(file, length + 1) == INSPECTOR_LIMIT);
    free(frame); free(file);
}

static void deterministic_malformed_byte_inputs(void)
{
    uint8_t frame[128], base[512], mutated[512], saved[512];
    size_t frame_length = packet(frame, 6, 24, 24), length = global_header(base, 0, 1);
    frame[14 + 24 + 12] = 0x60;
    length = record(base, length, 0, frame, frame_length, (uint32_t)frame_length, 123);
    frame_length = packet(frame, 17, 20, 8);
    length = record(base, length, 0, frame, frame_length, (uint32_t)frame_length, 0);
    uint32_t state = UINT32_C(0x049c0ffe);
    for (size_t repeat = 0; repeat < 3000; ++repeat) {
        memcpy(mutated, base, length);
        for (size_t change = 0; change < 1 + repeat % 4; ++change) {
            state = state * UINT32_C(1664525) + UINT32_C(1013904223);
            size_t index = state % length;
            state = state * UINT32_C(1664525) + UINT32_C(1013904223);
            mutated[index] ^= (uint8_t)(1 + state % 255);
        }
        memcpy(saved, mutated, length);
        InspectorReport report, before; memset(&report, 0xa5, sizeof(report)); memcpy(&before, &report, sizeof(report));
        InspectorError error; Capture capture = {0};
        InspectorResult status = inspector_parse(mutated, length, &report, visit, &capture, &error);
        CHECK(status == error.result && memcmp(saved, mutated, length) == 0);
        if (status == INSPECTOR_OK) {
            size_t count = 0;
            for (size_t i = 0; i < INSPECTOR_CLASS_COUNT; ++i) count += report.counts[i];
            CHECK(count == report.records && report.records == capture.calls && report.records <= INSPECTOR_MAX_RECORDS);
        } else CHECK(capture.calls == 0 && memcmp(&report, &before, sizeof(report)) == 0);
        size_t captured = repeat % sizeof(frame);
        for (size_t i = 0; i < captured; ++i) {
            state = state * UINT32_C(1664525) + UINT32_C(1013904223); frame[i] = (uint8_t)(state >> 24);
        }
        InspectorPacket result = inspector_decode(frame, captured, (uint32_t)(captured + repeat % 40));
        CHECK((unsigned)result.classification < INSPECTOR_CLASS_COUNT && result.reason != NULL);
    }
}

static void argument_contracts(void)
{
    uint8_t file[24]; global_header(file, 1, 0); InspectorReport report; InspectorError error;
    CHECK(inspector_parse(file, sizeof(file), NULL, NULL, NULL, &error) == INSPECTOR_ARGUMENT);
    CHECK(inspector_parse(NULL, 1, &report, NULL, NULL, &error) == INSPECTOR_ARGUMENT);
    CHECK(rejected(NULL, 0) == INSPECTOR_HEADER);
    decode(NULL, 1, 1, INSPECTOR_MALFORMED);
    decode(NULL, 0, 14, INSPECTOR_TRUNCATED);
    decode(file, sizeof(file), sizeof(file) - 1, INSPECTOR_MALFORMED);
    /* The size-limit check must reject before inspecting unavailable packet bytes. */
    decode(NULL, (size_t)INSPECTOR_MAX_CAPTURE + 1, INSPECTOR_MAX_CAPTURE + 1, INSPECTOR_MALFORMED);
    CHECK(strcmp(inspector_class_name((InspectorClass)-1), "UNKNOWN") == 0);
    CHECK(strcmp(inspector_class_name(INSPECTOR_CLASS_COUNT), "UNKNOWN") == 0);
}

static void run(const char *name, void (*test)(void)) { test(); ++cases; printf("ok %zu - %s\n", cases, name); }
int main(void)
{
    run("four endian/resolution variants and exact metadata", four_formats_and_metadata);
    run("options, padding and UDP logical lengths", options_padding_and_udp_logical_length);
    run("Ethernet boundaries and unsupported protocols", ethernet_and_unsupported_protocols);
    run("IPv4 boundaries and original/captured precedence", ipv4_boundaries_and_precedence);
    run("TCP and UDP framing boundaries", transport_bounds);
    run("fragments stop transport decoding", fragments_stop_transport_and_truncation_wins);
    run("global container rejections", global_container_rejections);
    run("record framing and timestamp bounds", record_framing_and_timestamps);
    run("every prefix and zero partial callbacks", every_prefix_and_transactional_callbacks);
    run("six exclusive classifications and conserved counts", classification_conservation);
    run("exact capture, record and file quotas", exact_resource_limits);
    run("3000 deterministic mutations and raw-byte decodes", deterministic_malformed_byte_inputs);
    run("null and invalid argument contracts", argument_contracts);
    printf("unit cases: %zu; deterministic mutation cases: 3000; assertions: %zu passed\n", cases, checks);
    return 0;
}
