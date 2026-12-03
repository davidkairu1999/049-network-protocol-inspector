#include "inspector.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void usage(FILE *stream) {
    fputs("Usage: pcap-inspect --file SYNTHETIC.pcap [--summary]\n"
          "       pcap-inspect --help\n"
          "Offline metadata only: classic PCAP 2.4, Ethernet II, IPv4, TCP/UDP.\n"
          "Use generated synthetic fixtures only. No payload or checksum validation.\n",
          stream);
}

static bool same_snapshot(const struct stat *before, const struct stat *after) {
    if (before->st_dev != after->st_dev || before->st_ino != after->st_ino ||
        before->st_size != after->st_size || before->st_mtime != after->st_mtime ||
        before->st_ctime != after->st_ctime) {
        return false;
    }
#ifdef __APPLE__
    return before->st_mtimespec.tv_nsec == after->st_mtimespec.tv_nsec &&
           before->st_ctimespec.tv_nsec == after->st_ctimespec.tv_nsec;
#else
    return before->st_mtim.tv_nsec == after->st_mtim.tv_nsec &&
           before->st_ctim.tv_nsec == after->st_ctim.tv_nsec;
#endif
}

static bool load_fixture(const char *path, uint8_t **data, size_t *length) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "open fixture: %s\n", strerror(errno));
        return false;
    }
    uint8_t *buffer = NULL;
    bool success = false;
    struct stat before;
    if (fstat(fd, &before) < 0) {
        fprintf(stderr, "stat fixture: %s\n", strerror(errno));
        goto done;
    }
    if (!S_ISREG(before.st_mode) || before.st_uid != geteuid()) {
        fputs("fixture must be an owned regular file\n", stderr);
        goto done;
    }
    if (before.st_size < 0 || (uintmax_t)before.st_size > INSPECTOR_MAX_FILE) {
        fputs("fixture exceeds file size limit\n", stderr);
        goto done;
    }
    size_t expected = (size_t)before.st_size;
    buffer = malloc(expected == 0 ? 1 : expected);
    if (buffer == NULL) {
        fputs("cannot allocate fixture buffer\n", stderr);
        goto done;
    }
    size_t used = 0;
    while (used < expected) {
        ssize_t amount = read(fd, buffer + used, expected - used);
        if (amount < 0 && errno == EINTR) {
            continue;
        }
        if (amount < 0) {
            fprintf(stderr, "read fixture: %s\n", strerror(errno));
            goto done;
        }
        if (amount == 0) {
            fputs("fixture ended before its recorded size\n", stderr);
            goto done;
        }
        used += (size_t)amount;
    }
    uint8_t extra;
    ssize_t amount;
    do {
        amount = read(fd, &extra, 1);
    } while (amount < 0 && errno == EINTR);
    if (amount < 0) {
        fprintf(stderr, "probe fixture end: %s\n", strerror(errno));
        goto done;
    }
    if (amount != 0) {
        fputs("fixture grew while reading\n", stderr);
        goto done;
    }
    struct stat after;
    if (fstat(fd, &after) < 0) {
        fprintf(stderr, "re-stat fixture: %s\n", strerror(errno));
        goto done;
    }
    if (!same_snapshot(&before, &after)) {
        fputs("fixture changed while reading\n", stderr);
        goto done;
    }
    success = true;
    *length = expected;

done:
    if (close(fd) < 0) {
        fprintf(stderr, "close fixture: %s\n", strerror(errno));
        success = false;
    }
    if (success) {
        *data = buffer;
    } else {
        free(buffer);
    }
    return success;
}

static void print_record(const InspectorRecord *record, void *context) {
    (void)context;
    if (ferror(stdout)) {
        return;
    }
    const InspectorPacket *packet = &record->packet;
    printf("record=%zu offset=%zu seconds=%" PRIu32 " fraction=%" PRIu32
           " captured=%" PRIu32 " original=%" PRIu32 " class=%s"
           " ethertype=0x%04x reason=%s",
           record->index, record->offset, record->seconds, record->fraction,
           record->captured_length, record->original_length,
           inspector_class_name(packet->classification),
           (unsigned)packet->ethertype, packet->reason);
    if (packet->ipv4) {
        printf(" source=%u.%u.%u.%u destination=%u.%u.%u.%u"
               " ip_header=%u ip_total=%u ip_protocol=%u",
               (unsigned)packet->source[0], (unsigned)packet->source[1],
               (unsigned)packet->source[2], (unsigned)packet->source[3],
               (unsigned)packet->destination[0], (unsigned)packet->destination[1],
               (unsigned)packet->destination[2], (unsigned)packet->destination[3],
               (unsigned)packet->ip_header_length, (unsigned)packet->ip_total_length,
               (unsigned)packet->ip_protocol);
    }
    if (packet->classification == INSPECTOR_TCP ||
        packet->classification == INSPECTOR_UDP) {
        printf(" source_port=%u destination_port=%u",
               (unsigned)packet->source_port, (unsigned)packet->destination_port);
    }
    if (packet->classification == INSPECTOR_TCP) {
        printf(" tcp_header=%u tcp_flags=0x%02x",
               (unsigned)packet->tcp_header_length, (unsigned)packet->tcp_flags);
    } else if (packet->classification == INSPECTOR_UDP) {
        printf(" udp_length=%u", (unsigned)packet->udp_length);
    }
    putchar('\n');
}

int main(int argc, char **argv) {
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        fprintf(stderr, "ignore SIGPIPE: %s\n", strerror(errno));
        return 2;
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return fflush(stdout) == 0 ? 0 : 2;
    }
    const char *path = NULL;
    bool summary = false;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--file") == 0 && path == NULL && i + 1 < argc) {
            path = argv[++i];
        } else if (strcmp(argv[i], "--summary") == 0 && !summary) {
            summary = true;
        } else {
            usage(stderr);
            return 2;
        }
    }
    if (path == NULL || path[0] == '\0') {
        usage(stderr);
        return 2;
    }
    uint8_t *data = NULL;
    size_t length = 0;
    if (!load_fixture(path, &data, &length)) {
        return 2;
    }
    InspectorReport report;
    InspectorError error;
    InspectorResult result = inspector_parse(data, length, &report,
                                             summary ? NULL : print_record,
                                             NULL, &error);
    free(data);
    if (result != INSPECTOR_OK) {
        fprintf(stderr, "container error at byte %zu: %s\n", error.offset,
                error.reason);
        return 2;
    }
    printf("pcap=2.4 byte_order=%s precision=%s snaplen=%" PRIu32
           " records=%zu captured_bytes=%" PRIu64 " original_bytes=%" PRIu64 "\n",
           report.little_endian ? "little" : "big",
           report.nanoseconds ? "nanoseconds" : "microseconds", report.snaplen,
           report.records, report.captured_bytes, report.original_bytes);
    for (size_t i = 0; i < INSPECTOR_CLASS_COUNT; ++i) {
        printf("%s=%zu%s", inspector_class_name((InspectorClass)i), report.counts[i],
               i + 1 == INSPECTOR_CLASS_COUNT ? "\n" : " ");
    }
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fputs("cannot write metadata output\n", stderr);
        return 2;
    }
    return report.counts[INSPECTOR_TRUNCATED] != 0 ||
           report.counts[INSPECTOR_MALFORMED] != 0 ? 1 : 0;
}
