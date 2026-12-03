# Architecture

## Modules and ownership

`include/inspector.h` defines the fixed public metadata structures and bounds.
`src/inspector.c` contains byte readers, packet decoding, and two-pass container
parsing. It has no allocation, filesystem, clock, or network calls. `src/main.c`
owns CLI parsing, one file descriptor, one file buffer, and metadata printing.
There are no threads or background processes.

```text
owned regular synthetic fixture
          |
read-only bounded loader -- reject growth, short read, changed metadata
          |
immutable byte buffer (at most 16 MiB)
          |
pass 1: validate entire PCAP container -- error: no packet output
          |
pass 2: decode each record --> metadata callback --> stdout
          |
exclusive aggregate classification counts
```

`inspector_parse` takes caller-owned immutable bytes. The input must remain
unchanged for the entire call, including visitor calls; overlapping outputs or
callbacks mutating input violate that contract. The visitor's record pointer is
valid only for that call, but its value can be copied. Diagnostic strings are
static. No pointer into packet data escapes. An invalid container leaves the
caller report untouched and invokes no visitor. Optional error output contains a
code, byte offset, and fixed reason. Visitors cannot abort parsing.

Time is O(file size + record count), with two bounded sequential passes and no
recursive work. Auxiliary parser memory is constant. CLI buffer memory is at most
16 MiB. Aggregate original/captured bytes use 64-bit counters; 4,096 records of
32-bit original lengths fit without overflow.

## Container layout and decisions

| Offset | Global header field | Bytes |
| --- | --- | --- |
| 0 | Magic determining byte order and timestamp precision | 4 |
| 4 | Major 2 / minor 4 | 2 / 2 |
| 8 | Legacy Reserved1 / Reserved2, ignored | 4 / 4 |
| 16 | Nonzero snapshot length | 4 |
| 20 | Exact link word 1 | 4 |

Each following record has a 16-byte header: seconds, fractional seconds, captured
length, original length (four 32-bit words), followed by exactly captured-length
bytes. Container integer order follows its magic; network header fields always
use big-endian order. Reads combine unsigned bytes explicitly; there are no
unaligned structure casts or host-endian assumptions.

Supported raw magic bytes are `a1 b2 c3 d4` / `d4 c3 b2 a1` (microseconds) and
`a1 b2 3c 4d` / `4d 3c b2 a1` (nanoseconds). Fractional timestamps must be below
1,000,000 or 1,000,000,000 respectively. Seconds are reported numerically without
calendar conversion. The legacy reserved words are ignored, including nonzero
values. Exact link word 1 intentionally excludes additional FCS information.
Zero records is a valid container. A zero-length record is structurally possible
and receives a packet classification. Partial global/record headers or record
data are fatal container errors. A file cut exactly at a record boundary is a
valid shorter capture; the format has no total-record declaration to detect that.

Before adding offsets, the parser compares required lengths to remaining bytes.
It validates captured <= original, captured <= snaplen, project limits, timestamp
fractions, and complete file consumption. The first pass performs no callbacks;
a late malformed container record cannot produce misleading earlier output.

## Packet classification precedence

Each record receives exactly one class. Details already proven safe can be
retained in its metadata; zero-valued fields must not be mistaken for decoded
transport fields. Only TCP/UDP classes expose ports in CLI output.

1. Invalid packet API bounds or an original Ethernet frame under 14 bytes are
   malformed. An original frame large enough but capture under 14 is truncated.
2. Any non-IPv4 EtherType, including VLAN, IPv6, and Ethernet length/LLC forms, is
   unsupported. No deeper reads occur.
3. For IPv4, an original remainder under 20 bytes is malformed; a captured
   remainder under 20 is truncated. Then version must be 4, IHL at least 20,
   total length at least IHL and no larger than the original remainder.
4. Missing captured IPv4 options are truncated. Once its complete consistent
   header is available, IPv4 address/protocol metadata is populated. If total
   length exceeds the captured remainder, the record is truncated and transport
   decoding stops, even when the transport base header happens to be captured.
5. With a fully captured datagram, MF or nonzero fragment offset classifies as
   fragment. The first fragment also stops before transport parsing. There is no
   reassembly, fragment geometry validation, or reserved-flag validation.
6. TCP needs a 20-byte payload header and a data offset from 20 bytes through the
   IPv4 payload length. UDP needs an 8-byte header and length from 8 through the
   IPv4 payload length. Violations are malformed. UDP trailing logical bytes
   beyond its declared length are ignored. Other IPv4 protocols are unsupported.

Ethernet padding beyond the IPv4 total length is ignored. IPv4/TCP option contents,
checksums, TCP state/flags combinations, and application data are not validated.
The terms TCP/UDP mean that the supported header-boundary checks passed, not that
the packet is valid for delivery to a real network stack.

## File reader and fault seams

The CLI opens `O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC`, then uses `fstat`
to require a regular file owned by the effective user and a bounded size. It
allocates that size (one byte for an empty file), handles short reads and EINTR,
checks one byte beyond the expected end, and compares descriptor metadata after
reading. Every path attempts descriptor closure and releases owned memory.
`O_NOFOLLOW` protects the final component, not every parent component. Ancestor paths must also be caller-owned and stable. Metadata
checks detect ordinary concurrent edits, not malicious same-size mutation that
restores metadata. Use stable owned synthetic fixtures, not a concurrently
modified namespace. The parser itself sees an immutable in-memory snapshot.

Test-only forced includes wrap `malloc`, `free`, `open`, `read`, `fstat`, and
`close` in a separately compiled CLI object. The driver checks that tracked
allocations and descriptors are balanced before exit. The production executable contains no fault environment variables or
injection branches. Parser allocation failures are not simulated because it does
not allocate. SIGPIPE is ignored for metadata output so a failed write can return
exit 2. No input path is opened for writing.

## Primary references

- [PCAP capture format draft-ietf-opsawg-pcap-09](https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-opsawg-pcap-09.html), a work-in-progress Internet-Draft, not an RFC.
- [IANA PCAP link types](https://www.iana.org/assignments/pcap), Ethernet value 1.
- [RFC 894](https://www.rfc-editor.org/rfc/rfc894.html), IP over Ethernet and padding.
- [RFC 791](https://www.rfc-editor.org/rfc/rfc791.html), IPv4 header layout and fragmentation.
- [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html), TCP header/data offset.
- [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html), UDP header and length.
- [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737.html), documentation address blocks used by synthetic fixtures.
