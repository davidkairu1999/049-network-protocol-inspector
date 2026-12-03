#ifndef P100_INSPECTOR_H
#define P100_INSPECTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define INSPECTOR_MAX_FILE (16U * 1024U * 1024U)
#define INSPECTOR_MAX_RECORDS 4096U
#define INSPECTOR_MAX_CAPTURE 65535U

typedef enum {
    INSPECTOR_TCP, INSPECTOR_UDP, INSPECTOR_FRAGMENT,
    INSPECTOR_UNSUPPORTED, INSPECTOR_TRUNCATED, INSPECTOR_MALFORMED,
    INSPECTOR_CLASS_COUNT
} InspectorClass;

typedef enum {
    INSPECTOR_OK, INSPECTOR_ARGUMENT, INSPECTOR_LIMIT,
    INSPECTOR_HEADER, INSPECTOR_RECORD
} InspectorResult;

typedef struct {
    InspectorClass classification;
    const char *reason; /* Static diagnostic; never points into packet bytes. */
    uint16_t ethertype;
    bool ipv4; /* True only after a complete, consistent IPv4 header. */
    uint8_t source[4], destination[4];
    uint8_t ip_header_length, ip_protocol;
    uint16_t ip_total_length;
    uint16_t source_port, destination_port;
    uint8_t tcp_header_length, tcp_flags;
    uint16_t udp_length;
} InspectorPacket;

typedef struct {
    size_t index; /* Zero based. */
    size_t offset; /* PCAP record-header offset. */
    uint32_t seconds, fraction, captured_length, original_length;
    InspectorPacket packet;
} InspectorRecord;

typedef struct {
    bool little_endian, nanoseconds;
    uint32_t snaplen;
    size_t records;
    size_t counts[INSPECTOR_CLASS_COUNT]; /* Exclusive classes sum to records. */
    uint64_t captured_bytes, original_bytes;
} InspectorReport;

typedef struct {
    InspectorResult result;
    size_t offset;
    const char *reason; /* Static string. */
} InspectorError;

typedef void (*InspectorVisitor)(const InspectorRecord *record, void *context);

/* No allocation or I/O. data must remain immutable for the complete call,
 * including callbacks. No raw packet/payload pointers escape. A callback's
 * record pointer is valid only during that callback; copying the value is safe.
 * The first pass validates the entire container. On error report is untouched
 * and visitor is never called. error is optional. report is required; data may
 * be NULL only when length is zero (then the file header is incomplete).
 * The second pass classifies each packet. Malformed/truncated packets do not
 * fail the container. Work is O(length + records), bounded by the constants.
 * Success means complete supported framing, not complete protocol validity.
 */
InspectorResult inspector_parse(const uint8_t *data, size_t length,
                                InspectorReport *report,
                                InspectorVisitor visitor, void *context,
                                InspectorError *error);

/* Decode Ethernet II/IPv4 metadata only. captured is actual available bytes;
 * original is a declaration, never a memory bound. Invalid arguments/limits
 * classify as MALFORMED. At each layer original-size inconsistency is checked
 * before capture truncation. For IPv4: total > original remainder => MALFORMED;
 * total > captured remainder => TRUNCATED without transport decoding. A fully
 * captured valid IPv4 header is retained as metadata in the latter case.
 * MF/nonzero fragment offset stops transport decoding. UDP accepts a length
 * from 8 through the IPv4 payload length; trailing logical bytes are ignored.
 * Unsupported EtherTypes/IP protocols are UNSUPPORTED. Options are skipped
 * within validated header lengths; checksums and payloads are not inspected.
 */
InspectorPacket inspector_decode(const uint8_t *data, size_t captured,
                                 uint32_t original);
const char *inspector_class_name(InspectorClass classification);

#endif
