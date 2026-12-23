import sys
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

output = Path(tempfile.mkdtemp(prefix="amnezia-offline-", dir=tempfile.gettempdir()))
tests = Path(sys.argv[1]).resolve()
pattern = "^(ServersModelSyncTest|UiServersModelAndControllerTest|UiIpModelAndControllerTest|WinTunReadyTest|WinExclusionRoutesTest|ServerLatencyTest)$"
args = ["ctest", "--test-dir", str(tests), "-C", "Release", "-R", pattern]
listed = json.loads(subprocess.check_output(args + ["--show-only=json-v1"], encoding="utf8"))
expected = set(pattern[2:-2].split("|"))
if {t["name"] for t in listed["tests"]} != expected or len(listed["tests"]) != 6:
    raise SystemExit("Expected six tests")
for t in listed["tests"]:
    exe = Path(t["command"][0]).resolve()
    assert exe.parent == tests.parent / "Release" and exe.is_file()
    if t["name"].startswith(("Ui", "ServersModel")):
        assert any(p["name"] == "ENVIRONMENT" and "AMNEZIA_OFFLINE_TEST=1" in p["value"] for p in t["properties"])
subprocess.run(args + ["-N"], check=True)
spec = (tests / "CTestTestfile.cmake").read_text(encoding='utf8')
for test in listed["tests"]:
    executable = Path(test['command'][0]).as_posix()
    filename = test['name'] + '.txt'
    spec = spec.replace('"' + executable + '")', '"' + executable + '" "-o" "' + filename + ',txt")')
(output / "CTestTestfile.cmake").write_text(spec,encoding='utf8')
args[2] = str(output)
copied = json.loads(subprocess.check_output(args + ["--show-only=json-v1"],encoding="utf8"))
assert len(copied["tests"]) == 6
for a,b in zip(listed['tests'], copied['tests']):
    assert a['name'] == b['name'] and a['command'] + ['-o',a['name']+'.txt,txt'] == b['command']
env = {k:v for k,v in os.environ.items() if not k.endswith(('_ENDPOINT','_PUBLIC_KEY_B64'))}
env.update(AMNEZIA_OFFLINE_TEST="1", QT_QPA_PLATFORM="offscreen", QT_QUICK_CONTROLS_STYLE="Basic",
           QT_QUICK_BACKEND="software", QT_QPA_FONTDIR=str(Path("client/fonts").resolve()),
           TEMP=str(output), TMP=str(output))
env["PATH"] = str(Path(env["QT_ROOT_PATH"]) / "msvc2022_64/bin") + ";" + env["PATH"]


def synthetic_profile(index, awg):
    placeholder = base64.b64encode(bytes([index]) * 32).decode()
    fields = ["[Interface]", "Address = 192.0.2.20/32", f"PrivateKey = {placeholder}"]
    if awg:
        fields.extend(["Jc = 3", "Jmin = 20", "Jmax = 25"])
    fields.extend(["[Peer]", f"PublicKey = {placeholder}", f"Endpoint = 192.0.2.{index}:51820", "AllowedIPs = 0.0.0.0/0"])
    return "\n".join(fields) + "\n"


data = {"config":synthetic_profile(1, True),"hostName":"192.0.2.1","port":51820,"client_ip":"192.0.2.20","allowed_ips":["0.0.0.0/0"]}
awg = {"last_config":json.dumps(data),"isThirdPartyConfig":True,"port":"51820","transport_proto":"udp"}
env["THIRD_PARTY_AWG_VPN_KEY"] = json.dumps({"description":"AWG Server","hostName":data["hostName"],
    "defaultContainer":"amnezia-awg","containers":[{"container":"amnezia-awg","awg":awg}]})
env["THIRD_PARTY_WIRE_GUARD_VPN_KEY"] = synthetic_profile(3, False)
env["THIRD_PARTY_XRAY_VPN_KEY"] = f"vless://{uuid.uuid4()}@192.0.2.2:443?encryption=none&security=tls&type=tcp&sni=placeholder.invalid#example"
with (output / 'result.txt').open('wb') as stream:
    p = subprocess.Popen(args + ["--no-tests=error", "--output-on-failure", "--timeout", "90"],
                         cwd=output, env=env, stdout=stream, stderr=subprocess.STDOUT)
    print("ctest pid",p.pid,"results",output,flush=True)
    rc = p.wait()
for line in (output/'result.txt').read_text('utf-8',errors='replace').splitlines():
    if re.match(r'^\s*\d+/\d+ Test +#|^\d+% tests passed',line):
        print(line[:126])
    elif line.startswith('Test command failed to start') or line.startswith('Process not started'):
        print(line[:70])
log = '\n'.join((output/(t['name']+'.txt')).read_text('utf-8',errors='replace') for t in copied['tests'] if (output/(t['name']+'.txt')).is_file())
for i, line in enumerate(Path("client/tests/testServersModelSync.cpp").read_text(encoding="utf8").splitlines(),1):
    if "QVERIFY2(" in line and line.split('"')[-2] in log:
        print("assertion at",i)
for lineno in re.findall(r'Loc: .{1,300}\((\d+)\)',log):
    print("failed at line",lineno)
for line in log.splitlines():
    if line.startswith('Totals:') or 'Test children' in line or line.startswith('FAIL!'):
        print(line.split(')')[0]+')' if line.startswith('FAIL!') else line)
print("exit",rc)
if rc:
    print('launch diagnostics', [(s,log.lower().count(s)) for s in ['access denied','0xc000','exception','segfault','dll','not found','failed to start','bad command','timeout','test failed','qfatal','could not','missing','aborted']])
    print('status codes', re.findall(r'0x[cC][0-9a-fA-F]{7}', log)[:10])
if len(re.findall('Totals:',log)) != 6 or re.search(r'\b[1-9]\d* skipped',log):
    raise SystemExit("Missing or skipped Qt tests")
raise SystemExit(rc)
