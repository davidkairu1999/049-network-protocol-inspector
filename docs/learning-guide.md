# Learning guide — personal work pending

## Reading order

1. `include/inspector.h`: limits, classifications, callback lifetime, and error contract.
2. `src/inspector.c`: `read16`/`read32`, `validate`, then `inspector_parse`.
3. `inspector_decode`: follow the original-versus-captured boundary checks.
4. `src/main.c`: descriptor/buffer ownership and metadata-only output.
5. `tests/test_inspector.c`, generated fixture helpers, and CLI fault wrappers.

## Concepts

A binary parser must prove that bytes exist before reading them. A number stored
inside a file is a claim; it never creates accessible memory. Here original
length describes a packet before capture, while captured length describes the
bytes available now. Checking both prevents confusing a malformed declaration
with an intentionally shortened capture.

Endianness determines the order of bytes in an integer. PCAP headers follow file
endianness, but Ethernet/IP/TCP/UDP headers remain in network (big-endian) order.
Explicit unsigned-byte operations avoid alignment and aliasing assumptions.

Two-pass parsing trades a second bounded scan for transactional reporting: the
first pass confirms the complete container, so the second cannot print a partial
success before discovering a later framing error. This depends on the caller
keeping input immutable throughout both passes.

## Prediction exercises

- Predict the class when original length is 60 and captured length is 10. Then
  change original length to 10. Explain why the answers differ.
- A TCP header is fully captured but IPv4 total length is larger than captured
  data. Predict the result under the documented conservative policy.
- Predict the result of truncating a file in the middle of a record, and exactly
  between two records. Explain what PCAP cannot tell the parser.
- Predict what changes when converting a fixture from little-endian microseconds
  to big-endian nanoseconds while preserving equivalent packet metadata.
- A UDP length is 8 but IPv4 payload is 12. Explain the accepted trailing bytes.

## Debugging exercises

Set a breakpoint at `validate` and follow a malformed captured length without
allowing an unsafe read. Watch a late bad record suppress every callback. In a
scratch branch, remove one packet boundary check and run the deterministic
mutation/prefix tests under ASan; restore the check afterward. Use the CLI fault
binary to trace allocation failure, EINTR retry, and an error after a short read.
Do not use real traffic or private files for these exercises.

## Interview questions

- Why can original length never authorize a memory read?
- What makes unaligned structure casts dangerous for a portable binary parser?
- Why does a first fragment still stop transport decoding in this program?
- Which assumptions make the two-pass callback contract valid?
- What does a passing sanitizer run establish, and what does it not establish?
- Why are protocol classification counts mutually exclusive?
- Why is PCAP framing success weaker than packet validity?

## Reserved independent challenge — unimplemented

Add bounded IPv6 fixed-header decoding with explicit unsupported-extension-header
behavior. Design boundary/classification tests first. Do not add live capture,
payload dumping, reassembly, scanning, or injection. This challenge is deliberately
absent from the current implementation.

Documentation reviewed: **pending**. Personal code walkthrough: **pending**.
Independent change: **pending**. Running generated tests does not establish the
user's independent learning or mastery.
