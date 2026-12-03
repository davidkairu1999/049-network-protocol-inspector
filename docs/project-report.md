# Project 049 — Network Protocol Inspector

## Outcome and scope

Local implementation and QA: **PASS**. Repository:
[049-network-protocol-inspector](https://github.com/davidkairu1999/049-network-protocol-inspector).
The publication step verifies the final SHA, public ownership, clean archive,
and matching Linux workflow separately. Use **Implemented** after those release
checks pass; **Completed** and personal mastery are not claimed here.

The application is a defensive offline C17 parser for generated synthetic classic
PCAP fixtures. It supports both byte orders and both timestamp resolutions,
Ethernet II, IPv4, and TCP/UDP header metadata. It prints bounded metadata and
exclusive aggregate protocol/classification counts. It performs no networking,
live capture, replay, injection, scanning, payload dumping, or credential extraction.

## Engineering decisions and invariants

A 24-byte global header and repeated 16-byte record headers are read through
explicit byte operations. The allocation-free parser first validates the complete
container, then decodes packets and invokes callbacks. Invalid containers cannot
produce partial metadata, and failed calls preserve the caller's report.

Original packet lengths constrain declarations; captured lengths alone authorize
memory access. Malformed and truncated packets are reported independently from
unsupported protocols and fragments. Every record contributes to exactly one of
six class counters. A conservative policy stops transport decoding whenever the
IPv4 total exceeds captured bytes. The runtime owns one bounded read-only buffer;
all descriptor/memory cleanup paths have targeted fault coverage.

Limits are 16 MiB/file, 4,096 records, and 65,535 captured bytes/record. These bounds
also make 64-bit aggregate byte totals safe. Caller-owned immutable input and a
stable owned fixture namespace remain explicit requirements.

## Verified evidence

- 13 deterministic C cases with 58,501 assertions; 17 real CLI test methods.
- 3,000 seeded container mutations, 3,000 raw-byte packet decodes, every-prefix
  tests, exact quota cases, and 24 seeded CLI mutations.
- Separate AddressSanitizer and UndefinedBehaviorSanitizer builds passed the
  entire suite. Clang static analysis exited 0 with no diagnostics.
- Actual LLVM coverage: 392/397 source lines (98.74%) and 210/224 branches
  (93.75%); all 13 measured production functions executed.
- Actual demo includes one TCP, UDP, fragment, unsupported, truncated, and
  malformed record. Inspector exit 1 deliberately reports the two negatives;
  the demo driver exits 0 after validating that outcome.

See [verification](verification.md), [machine-readable results](verification.json),
[architecture](architecture.md), and [actual terminal demonstration](demo.txt).
There is no benchmark, standard-library vulnerability audit, or proof of complete
memory safety claimed. TSan does not apply to this single-threaded application.

## Limitations and learning handoff

Only classic PCAP 2.4 with exact Ethernet link word 1 is accepted. PCAPNG, VLAN,
IPv6, reassembly, checksum validation, option-content validation, fragment geometry,
and TCP state validation are absent. A complete container or TCP/UDP classification
is weaker than complete network protocol validity. The PCAP reference is an
Internet-Draft, not an RFC. The file reader rejects final-component symlinks but
requires stable caller-owned ancestor paths and does not prove synthetic provenance.

Documentation review: pending. Personal walkthrough: pending. Independent change:
pending. The reserved unimplemented challenge is bounded IPv6 fixed-header
decoding with explicit unsupported-extension-header behavior.

## Evidence-based résumé draft

Implemented a bounded C17 offline PCAP inspector with two-pass framing validation,
explicit endian decoding, IPv4/TCP/UDP metadata classification, and resource-failure
tests; verified 30 named unit/CLI tests plus 3,000 deterministic parser mutations,
separate ASan/UBSan runs, and measured 98.74% source-line coverage.

This draft describes verified implementation work, not independently demonstrated
personal expertise; review and adapt it after the learning walkthrough.
