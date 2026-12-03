"""Capture real output from a generated six-class synthetic PCAP fixture."""
import os
from pathlib import Path
import subprocess
import tempfile

from fixtures import ethernet_other, ipv4, pcap, tcp, udp

root = Path(__file__).resolve().parents[1]
binary = Path(os.environ.get("INSPECTOR_BIN", root / "build" / "pcap-inspect")).resolve()
complete = tcp()
records = [complete, udp(), ipv4(6, b"\x00", fragment=0x2000), ethernet_other(),
           (complete[:54], len(complete)), udp(b"", declared_length=7)]
with tempfile.TemporaryDirectory(prefix="p100-inspector-demo-") as scratch:
    cwd = Path(scratch).resolve()
    fixture = cwd / "generated.pcap"
    fixture.write_bytes(pcap(records))
    result = subprocess.run([str(binary), "--file", str(fixture)], cwd=cwd,
                            capture_output=True, text=True, timeout=8, check=False)
    if result.returncode != 1 or result.stderr:
        raise SystemExit(f"unexpected demo status {result.returncode}: {result.stderr}")
    print("Generated fixture; expected exit=1 because TRUNCATED and MALFORMED records are included.")
    print(result.stdout, end="")
