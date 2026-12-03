#include "inspector.h"

#include <string.h>

/* Callers prove the byte range exists before these unaligned-safe reads. */
static uint16_t read16(const uint8_t *p, bool little) {
    if (little) {
        return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
    }
    return (uint16_t)((uint16_t)((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read32(const uint8_t *p, bool little) {
    if (little) {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    }
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static InspectorPacket classified(InspectorPacket packet, InspectorClass kind,
                                  const char *reason) {
    packet.classification = kind;
    packet.reason = reason;
    return packet;
}

InspectorPacket inspector_decode(const uint8_t *data, size_t captured,
                                 uint32_t original) {
    InspectorPacket packet = {0};
    packet.classification = INSPECTOR_MALFORMED;
    packet.reason = "invalid_packet_bounds";
    if ((data == NULL && captured != 0) || captured > INSPECTOR_MAX_CAPTURE ||
        captured > original) {
        return packet;
    }
    if (original < 14) {
        return classified(packet, INSPECTOR_MALFORMED, "ethernet_original_short");
    }
    if (captured < 14) {
        return classified(packet, INSPECTOR_TRUNCATED, "ethernet_capture_short");
    }
    packet.ethertype = read16(data + 12, false);
    if (packet.ethertype != 0x0800) {
        return classified(packet, INSPECTOR_UNSUPPORTED, "ethernet_type");
    }

    /* All offsets below are relative to the Ethernet payload. Original size
     * constrains declarations; only captured size authorizes memory access. */
    size_t available = captured - 14;
    uint32_t original_ip = original - 14;
    if (original_ip < 20) {
        return classified(packet, INSPECTOR_MALFORMED, "ipv4_original_short");
    }
    if (available < 20) {
        return classified(packet, INSPECTOR_TRUNCATED, "ipv4_capture_short");
    }
    const uint8_t *ip = data + 14;
    size_t header = (size_t)(ip[0] & 15U) * 4U;
    uint16_t total = read16(ip + 2, false);
    if ((ip[0] >> 4) != 4 || header < 20) {
        return classified(packet, INSPECTOR_MALFORMED, "ipv4_version_or_ihl");
    }
    if (total < header || total > original_ip) {
        return classified(packet, INSPECTOR_MALFORMED, "ipv4_total_length");
    }
    if (header > available) {
        return classified(packet, INSPECTOR_TRUNCATED, "ipv4_options_capture_short");
    }
    packet.ipv4 = true;
    packet.ip_header_length = (uint8_t)header;
    packet.ip_total_length = total;
    packet.ip_protocol = ip[9];
    memcpy(packet.source, ip + 12, sizeof(packet.source));
    memcpy(packet.destination, ip + 16, sizeof(packet.destination));
    if (total > available) {
        return classified(packet, INSPECTOR_TRUNCATED, "ipv4_payload_capture_short");
    }
    if ((read16(ip + 6, false) & 0x3fffU) != 0) {
        return classified(packet, INSPECTOR_FRAGMENT, "ipv4_fragment");
    }

    const uint8_t *transport = ip + header;
    size_t payload = (size_t)total - header;
    if (packet.ip_protocol == 6) {
        if (payload < 20) {
            return classified(packet, INSPECTOR_MALFORMED, "tcp_header_short");
        }
        size_t tcp_header = (size_t)(transport[12] >> 4) * 4U;
        if (tcp_header < 20 || tcp_header > payload) {
            return classified(packet, INSPECTOR_MALFORMED, "tcp_data_offset");
        }
        packet.source_port = read16(transport, false);
        packet.destination_port = read16(transport + 2, false);
        packet.tcp_header_length = (uint8_t)tcp_header;
        packet.tcp_flags = transport[13];
        return classified(packet, INSPECTOR_TCP, "tcp_header");
    }
    if (packet.ip_protocol == 17) {
        if (payload < 8) {
            return classified(packet, INSPECTOR_MALFORMED, "udp_header_short");
        }
        uint16_t udp_length = read16(transport + 4, false);
        if (udp_length < 8 || udp_length > payload) {
            return classified(packet, INSPECTOR_MALFORMED, "udp_length");
        }
        packet.source_port = read16(transport, false);
        packet.destination_port = read16(transport + 2, false);
        packet.udp_length = udp_length;
        return classified(packet, INSPECTOR_UDP, "udp_header");
    }
    return classified(packet, INSPECTOR_UNSUPPORTED, "ipv4_protocol");
}

static InspectorResult fail(InspectorError *error, InspectorResult result,
                            size_t offset, const char *reason) {
    if (error != NULL) {
        *error = (InspectorError){result, offset, reason};
    }
    return result;
}

static InspectorResult validate(const uint8_t *data, size_t length,
                                InspectorReport *report, InspectorError *error) {
    if (length > INSPECTOR_MAX_FILE) {
        return fail(error, INSPECTOR_LIMIT, 0, "file_size_limit");
    }
    if (length < 24) {
        return fail(error, INSPECTOR_HEADER, length, "incomplete_file_header");
    }
    uint32_t magic = read32(data, false);
    switch (magic) {
    case 0xa1b2c3d4U: break;
    case 0xd4c3b2a1U: report->little_endian = true; break;
    case 0xa1b23c4dU: report->nanoseconds = true; break;
    case 0x4d3cb2a1U:
        report->little_endian = true;
        report->nanoseconds = true;
        break;
    default: return fail(error, INSPECTOR_HEADER, 0, "unsupported_magic");
    }
    bool little = report->little_endian;
    if (read16(data + 4, little) != 2 || read16(data + 6, little) != 4) {
        return fail(error, INSPECTOR_HEADER, 4, "unsupported_version");
    }
    /* Legacy timezone/accuracy words at offsets 8 and 12 are ignored. */
    report->snaplen = read32(data + 16, little);
    if (report->snaplen == 0) {
        return fail(error, INSPECTOR_HEADER, 16, "zero_snaplen");
    }
    if (read32(data + 20, little) != 1) {
        return fail(error, INSPECTOR_HEADER, 20, "unsupported_link_word");
    }
    size_t offset = 24;
    while (offset < length) {
        if (report->records == INSPECTOR_MAX_RECORDS) {
            return fail(error, INSPECTOR_LIMIT, offset, "record_count_limit");
        }
        if (length - offset < 16) {
            return fail(error, INSPECTOR_RECORD, offset, "incomplete_record_header");
        }
        uint32_t fraction = read32(data + offset + 4, little);
        uint32_t captured = read32(data + offset + 8, little);
        uint32_t original = read32(data + offset + 12, little);
        uint32_t scale = report->nanoseconds ? 1000000000U : 1000000U;
        if (fraction >= scale) {
            return fail(error, INSPECTOR_RECORD, offset + 4, "timestamp_fraction");
        }
        if (captured > original || captured > report->snaplen) {
            return fail(error, INSPECTOR_RECORD, offset + 8, "capture_length");
        }
        if (captured > INSPECTOR_MAX_CAPTURE) {
            return fail(error, INSPECTOR_LIMIT, offset + 8, "capture_size_limit");
        }
        if (captured > length - offset - 16) {
            return fail(error, INSPECTOR_RECORD, offset + 16, "incomplete_record_data");
        }
        report->records++;
        report->captured_bytes += captured;
        report->original_bytes += original;
        offset += 16 + (size_t)captured;
    }
    return INSPECTOR_OK;
}

InspectorResult inspector_parse(const uint8_t *data, size_t length,
                                InspectorReport *report,
                                InspectorVisitor visitor, void *context,
                                InspectorError *error) {
    if (report == NULL || (data == NULL && length != 0)) {
        return fail(error, INSPECTOR_ARGUMENT, 0, "invalid_argument");
    }
    InspectorReport result = {0};
    InspectorResult status = validate(data, length, &result, error);
    if (status != INSPECTOR_OK) {
        return status;
    }
    size_t offset = 24;
    for (size_t i = 0; i < result.records; ++i) {
        InspectorRecord record = {0};
        record.index = i;
        record.offset = offset;
        record.seconds = read32(data + offset, result.little_endian);
        record.fraction = read32(data + offset + 4, result.little_endian);
        record.captured_length = read32(data + offset + 8, result.little_endian);
        record.original_length = read32(data + offset + 12, result.little_endian);
        record.packet = inspector_decode(data + offset + 16,
                                         record.captured_length,
                                         record.original_length);
        result.counts[record.packet.classification]++;
        if (visitor != NULL) {
            visitor(&record, context);
        }
        offset += 16 + (size_t)record.captured_length;
    }
    *report = result;
    if (error != NULL) {
        *error = (InspectorError){INSPECTOR_OK, 0, "ok"};
    }
    return INSPECTOR_OK;
}

const char *inspector_class_name(InspectorClass classification) {
    static const char *const names[INSPECTOR_CLASS_COUNT] = {
        "TCP", "UDP", "FRAGMENT", "UNSUPPORTED", "TRUNCATED", "MALFORMED"
    };
    if ((unsigned)classification >= INSPECTOR_CLASS_COUNT) {
        return "UNKNOWN";
    }
    return names[classification];
}
