import argparse
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description="Check the Windows client's list updater against live GitHub releases")
parser.add_argument("binary", type=Path)
parser.add_argument("--personal", type=Path)
args = parser.parse_args()

with tempfile.TemporaryDirectory(prefix="dellreal-sync-") as tmp:
    root = Path(tmp)
    env = dict(os.environ, DELLREAL_TEST_FEEDS="1", DELLREAL_TEST_EXPORT=tmp,
               QT_QPA_PLATFORM="offscreen", QT_QUICK_CONTROLS_STYLE="Basic", QT_QUICK_BACKEND="software",
               AMNEZIA_OFFLINE_TEST="1", TMP=tmp, TEMP=tmp)
    if args.personal:
        env["DELLREAL_TEST_PERSONAL"] = str(args.personal.resolve())
    report = root / "report.txt"
    proc = subprocess.Popen([str(args.binary.resolve()), "routeSyncSettings", "routeSync", "routeReconnect", "-o", "report.txt,txt"],
                            env=env, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print("Qt test PID", proc.pid, flush=True)
    try:
        result = proc.wait(timeout=570)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    if report.exists():
        for line in report.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith(("PASS", "FAIL", "Totals", "   Loc:", "   Actual", "   Expected")):
                print(line[:250])
            elif "Imported and exported" in line or "Verified replacement" in line:
                print(line[-42:])
            elif ".qml:" in line and "file:" in line:
                print(line.split("file:")[-1][:220])
    if result:
        raise SystemExit(result)
    def networks(name):
        return [ipaddress.IPv4Network(row["hostname"]) for row in json.loads((root / name).read_bytes())]

    sources = networks("amnezia-ip.json") + networks("amnezia-ru-direct-ip.json")
    consolidated = networks("amnezia.json")
    assert consolidated == list(ipaddress.collapse_addresses(sources))
    print(len(sources), "source rows,", len(consolidated), "compact IPv4 routes")
