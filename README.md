# 049 — Network Protocol Inspector

A bounded C17 offline inspector for generated synthetic classic PCAP fixtures.
It decodes Ethernet II, IPv4, and TCP/UDP header metadata and reports unsupported,
fragmented, truncated, and malformed packets separately. It performs no networking
and never prints packet payloads. This is an educational parser, not a complete
protocol validator or a capture tool.

## Build and run

Requirements: Clang or GCC, Make, Python 3.10+ for tests, and a POSIX Linux or macOS
host. Runtime dependencies are the C/POSIX standard libraries. LLVM coverage tools
matching Clang are needed for `make coverage`; Xcode command-line tools provide
these on the verified macOS environment. No global installation is required.

```sh
make all debug
make test
make asan
make ubsan
make coverage
make analyze
make demo
```

The normal executable is `build/pcap-inspect`. `make demo` generates owned temporary
fixtures, runs the actual executable, and removes its fixtures. All examples and
tests use generated data and documentation-range IPv4 addresses.

```sh
build/pcap-inspect --help
build/pcap-inspect --file path/to/generated.pcap
build/pcap-inspect --file path/to/generated.pcap --summary
```

Supply only synthetic fixtures you own. The reader rejects nonregular files,
files owned by another effective user, final-component symlinks, and files over
16 MiB. It opens read-only and never writes the input. It cannot establish a
file's provenance; this repository does not inspect real traffic.

## Supported subset

- Classic PCAP 2.4: big/little endian, microsecond/nanosecond timestamps.
- Exact Ethernet link word `1`; other link types and FCS extension flags rejected.
- Ethernet II with IPv4 EtherType. IPv4 options and TCP options are skipped within
  validated header boundaries, not interpreted.
- TCP ports, header length, and flags; UDP ports and datagram length.
- One metadata line per record plus exclusive classification counts, or counts
  only with `--summary`. No raw byte, payload, MAC-address, or checksum output.

Limits: 16 MiB per file, 4,096 records, and 65,535 captured bytes per record.
Snaplen must be nonzero but may exceed 65,535; every captured length must fit both
snaplen and the project limit. Original lengths remain 32-bit declarations, never
memory bounds. The parser allocates nothing; the CLI owns one bounded file buffer.

Two complete passes ensure an invalid container produces no partial metadata.
A valid container can still contain malformed or truncated packets. Every packet
has exactly one classification: `TCP`, `UDP`, `FRAGMENT`, `UNSUPPORTED`,
`TRUNCATED`, or `MALFORMED`. Counts sum to the number of records.

| Exit | Meaning |
| --- | --- |
| 0 | Complete supported container, no malformed/truncated packet classifications |
| 1 | Complete container with at least one malformed or truncated packet |
| 2 | Usage, file I/O, resource limit, output error, or invalid container |

Unsupported protocols and fragments alone return 0. Exit 0 does not assert valid
checksums, valid option contents, meaningful TCP state, or complete protocol
conformance. Checksums are not verified. No reassembly, VLAN decoding, PCAPNG,
IPv6 decoding, replay, injection, live capture, or network access is implemented.

## Design and evidence

Read [architecture](docs/architecture.md), [verification](docs/verification.md),
[actual demo](docs/demo.txt), [learning guide](docs/learning-guide.md), and
[project report](docs/project-report.md). The implementation is intended to be
marked **Implemented** only after verified publication. Personal documentation
review, walkthrough, and independent change remain pending; **Completed** is not
claimed. The reserved challenge is bounded IPv6 fixed-header decoding.

The PCAP format reference is the work-in-progress
[IETF draft-ietf-opsawg-pcap-09](https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-opsawg-pcap-09.html),
not an RFC. Other layout references are linked in the architecture document.
