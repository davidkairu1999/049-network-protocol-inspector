# Verification

Local verification ran on 2026-12-02 using Apple Clang 21.0.0
(`clang-2100.3.34.2`), Darwin 25.6.0 arm64, and Python 3.10.11. No global tool or
compiler settings were modified. The initial normal/debug build compiled from
fresh outputs; the release step separately verifies a clean archive and the
published commit in Linux CI. Publication and CI are not claimed by this local
record; the release report records their exact SHA and workflow URL.

| Command | Observed result |
| --- | --- |
| `make all debug` | PASS, strict C17 warnings treated as errors |
| `make test` | PASS, 13 C cases / 58,501 assertions and 17 CLI methods; no skips |
| `make asan` | PASS, same complete C/CLI suite under AddressSanitizer |
| `make ubsan` | PASS, same suite; undefined behavior recovery disabled |
| `make coverage` | PASS, actual LLVM instrumentation/export of C and CLI tests |
| `make analyze` | PASS, exit 0 and no Clang analyzer diagnostics |
| `make demo` | PASS, actual generated six-class fixture; inspector exit 1 expected |

The debug executable was compiled with `-O0 -g3`; normal tests use the normal
executable. ASan, UBSan, and coverage each compile and execute separate binaries.
Compiler flags include `-Wall -Wextra -Wpedantic -Werror` and
`-D_POSIX_C_SOURCE=200809L`. macOS adds `_DARWIN_C_SOURCE` before system headers,
including forced test headers. Static analysis uses the same feature macros.
TSan is not applicable to this single-threaded program. No dependency vulnerability
audit is invented for the standard-library C runtime.

## Test scope

The 13 C cases cover all four endian/resolution formats; precise metadata;
IPv4/TCP options boundaries; Ethernet padding; UDP trailing logical bytes;
original/captured length precedence; TCP/UDP framing; fragments; unsupported
protocols; global/record header failures; timestamp limits; callback suppression;
conserved classification totals; exact file/capture/record quotas; and invalid
API arguments. Every prefix of a two-record fixture is tested. Prefixes ending
exactly at valid container boundaries are correctly accepted as shorter files.

A fixed-seed loop performs 3,000 container mutations and 3,000 separate raw-byte
packet decodes. These are bounded deterministic tests, not an exhaustive fuzzing
campaign. Input-preservation checks and untouched-output assertions exercise the
pure parser contract. The CLI suite additionally exercises 24 seeded mutations,
metadata-only output, summary mode, no partial output on a bad late record,
all six classes, owned scratch/input preservation, strict options, broken output
pipes, and prompt rejection of FIFO/directory/symlink/missing inputs.

A separately linked test CLI wraps allocation and file I/O. Tests inject
allocation failure, short reads, initial/read-probe EINTR, partial-read EIO,
early EOF, probe EIO, apparent growth, initial/re-stat failure, changed metadata,
and a close error after the real descriptor close. The driver checks allocation
and descriptor accounting on return. Production binaries do not contain these
fault selectors. C test processes have a 30-second deadline; CLI subprocesses
have deadlines of at most 8 seconds. These limits bound test hangs, not host
filesystem latency guarantees.

## Measured coverage

| Source | Lines | Branches |
| --- | --- | --- |
| `src/inspector.c` | 208 / 208 (100.00%) | 108 / 110 (98.18%) |
| `src/main.c` | 184 / 189 (97.35%) | 102 / 114 (89.47%) |
| Total | 392 / 397 (98.74%) | 210 / 224 (93.75%) |

All 13 measured production functions were executed. LLVM profiles merge the
unit executable, real CLI, and fault-instrumented CLI; test source files are
excluded. [coverage.txt](coverage.txt) retains the actual tool report, and
[verification.json](verification.json) retains numeric results. Remaining gaps
include rare environment/system failure branches and platform-specific metadata
paths. These measurements apply to this macOS configuration; Linux CI can have a
different compiled source denominator. Sanitizer and analyzer success do not
prove absence of every defect or complete protocol conformance.

## Reproduction and raw evidence

Run the commands above from the repository root. The Linux GitHub Actions
workflow runs normal/debug builds, the unit and CLI suite, separate sanitizers,
coverage, analysis, and the actual demo, and uploads the generated coverage report.
It does not require privileged capture or network access from the program.

Local raw logs are retained under ignored `build/release-evidence/`:
`initial-build.log`, `normal-debug.log`, `test.log`, `asan.log`, `ubsan.log`,
`coverage.log`, `analyze.log`, and `demo.log`. LLVM raw profiles, merged data,
JSON export, and text report are in `build/coverage/`. These generated directories
are reproducible build outputs rather than tracked evidence claims.
The tracked [demo.txt](demo.txt) records actual metadata from generated owned
fixtures; only the Make command echo is omitted, explicitly noted in the capture.

Personal documentation review, code walkthrough, and independent challenge
completion remain pending.
