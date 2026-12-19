#!/usr/bin/env python3
"""The helpers of tools/qk.py added for the TUI without a key: password audit, release checks,
qk self-update, key detection, OTP reset."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../tools"))
import qk  # noqa: E402


def fails(fn, text):
    try:
        fn()
    except qk.QkError as e:
        assert text in str(e), e
        return
    raise AssertionError(f"no error '{text}'")


# ---- password audit
res = qk.pwd_audit([
    {"name": "a", "password": "password"}, {"name": "b", "password": "aaaaaaaaaa"}, {"name": "c", "password": "abc1"},
    {"name": "d", "password": "abcdefg1"}, {"name": "e", "password": "abcdefghijklm"},
    {"name": "f", "password": "Tr0ub4dor&3xyz!"}, {"name": "g", "password": "Tr0ub4dor&3xyz!"},
    {"name": "h", "password": ""}, {"name": "i"}, {"name": "j", "password": "Zx9$kLm2#pQw8vNr"}])
assert dict(res["weak"]) == {"a": "a very common password", "b": "one character repeated", "c": "shorter than 8 characters",
                             "d": "short and of few character types", "e": "one character type only"}, res["weak"]
assert res["reused"] == [["f", "g"]] and res["empty"] == ["h", "i"]
assert qk.pwd_audit([]) == {"weak": [], "reused": [], "empty": []}
print("password audit: common, repeated, short, few types, one type, reused, empty")


class FakePwd(qk.Pwd):
    def __init__(self):
        self.recs = [{"id": 0, "name": "x", "flags": 0, "password": "pw0"}, {"id": 1, "name": "t", "flags": qk.PWD_TOUCH,
                                                                           "password": "pw1"}]

    def list(self):
        return [{k: v for k, v in r.items() if k != "password"} for r in self.recs]

    def get(self, rid, with_password=False):
        assert not (self.recs[rid]["flags"] & qk.PWD_TOUCH), "a button-protected password must not be read"
        return dict(self.recs[rid])


skipped = []
recs, n = qk.pwd_audit_records(FakePwd(), skipped.append)
assert [r["name"] for r in recs] == ["x"] and n == 1 and skipped == ["t"]
print("audit reads only passwords that do not need the button")

# ---- versions and release checks
assert qk.version_tuple("v1.2.10") > qk.version_tuple("1.2.9") and qk.version_tuple("1.0.0") == (1, 0, 0)
fails(lambda: qk.version_tuple("1.x"), "cannot read the version")

state = {"tag": "v1.1.0", "installed": "1.0.0", "fw": "1.0.0"}
qk._http_get = lambda url, accept=None: ('{"tag_name": "%s"}' % state["tag"]).encode()
qk.qk_version = lambda: state["installed"]
qk.device_info = lambda: (state["fw"], "00") if state["fw"] else (_ for _ in ()).throw(qk.QkError("no key"))
st = qk.update_status()
assert st == {"latest": "1.1.0", "qk": "1.0.0", "qk_newer": True, "firmware": "1.0.0", "firmware_newer": True}, st
state.update(installed="1.1.0", fw=None)
st = qk.update_status()
assert st["qk_newer"] is False and st["firmware"] is None and st["firmware_newer"] is False, st
state.update(installed="source checkout", fw="1.1.0")
st = qk.update_status()
assert st["qk_newer"] is False and st["firmware_newer"] is False
print("update status: newer, current, no key, source checkout")

# ---- self-update: only the package named in the signed manifest of the release
import hashlib  # noqa: E402
import json  # noqa: E402
import tempfile  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

os.environ["HOME"] = tempfile.mkdtemp()     # the downloads go to ~/.cache/quick-key
rel_key, other_key = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
qk.RELEASE_SIGNING_KEY = rel_key.public_key().public_bytes_raw().hex()


def github(version, wheel=b"wheel bytes", key=rel_key, manifest=None, sig=True, pkg=True, served=None):
    """Fake GitHub with one release vVERSION (also the latest)."""
    name = f"quick_key-{version}-py3-none-any.whl"
    m = {"version": version, "app": "quick-key.bin", "flash": []}
    if pkg:
        m["qk"] = {"file": name, "sha256": hashlib.sha256(wheel).hexdigest()}
    body = manifest if manifest is not None else json.dumps(m).encode()
    files = {"manifest.json": body, name: served if served is not None else wheel}
    if sig:
        files["manifest.json.sig"] = key.sign(body)
    info = {"tag_name": f"v{version}",
            "assets": [{"name": n, "browser_download_url": "dl/" + n} for n in files]}
    urls = []

    def get(url, accept=None):
        urls.append(url)
        if url.startswith("dl/"):
            return files[url[3:]]
        assert url.endswith("/releases/latest") or url.endswith(f"/releases/tags/v{version}"), url
        return json.dumps(info).encode()
    qk._http_get = get
    return urls


calls = []
qk.subprocess.run = lambda cmd, **kw: calls.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", "")
state["installed"] = "1.0.0"
github("2.1.0")
log = []
assert qk.self_update(log=log.append) == "2.1.0"
wheel = os.path.join(os.environ["HOME"], ".cache/quick-key/v2.1.0/quick_key-2.1.0-py3-none-any.whl")
assert calls[0] == [sys.executable, "-m", "pip", "install", "--quiet", "--upgrade", wheel], calls
assert open(wheel, "rb").read() == b"wheel bytes"
assert log == ["downloading qk 2.1.0...", "installing qk 2.1.0..."], log
urls = github("2.0.9")
assert qk.self_update("2.0.9") == "2.0.9" and calls[1][-1].endswith("quick_key-2.0.9-py3-none-any.whl")  # may be older
assert urls[0].endswith("/releases/tags/v2.0.9"), urls
print("self-update: signed package installed, latest and a given version")

for bad, text in ((dict(served=b"other bytes"), "checksum does not match the signed manifest"),
                  (dict(key=other_key), "invalid signature"),
                  (dict(sig=False), "no manifest.json.sig"),
                  (dict(pkg=False), "no signed qk package"),
                  (dict(manifest=json.dumps({"version": "2.0.0", "qk": {"file": "x.whl", "sha256": "0"}}).encode()),
                   "manifest of version 2.0.0")):
    github("2.1.0", **bad)
    n = len(calls)
    fails(lambda: qk.self_update(), text)
    assert len(calls) == n, f"pip must not run: {text}"
print("self-update refused: changed package, other key, no signature, no package, manifest of another version")

fails(lambda: qk.self_update("1.0.0/../../evil"), "not a release version")
fails(lambda: qk.self_update("1.0"), "not a release version")
github("2.1.0")
state["installed"] = "2.1.0"
n = len(calls)
assert qk.self_update() == "2.1.0" and len(calls) == n, "already current: nothing installed"
state["installed"] = "3.0.0"
fails(lambda: qk.self_update(), "older than the installed")
state["installed"] = "source checkout"
fails(lambda: qk.self_update(), "git pull")
state["installed"] = "1.0.0"
qk.subprocess.run = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "ERROR: no network\n")
fails(lambda: qk.self_update(), "ERROR: no network")
print("self-update: bad version, current, older, source checkout, pip failure")

# ---- key detection never raises and opens no device (an open, and its
# close, would break another program's FIDO request waiting for the button)
import fido2.hid  # noqa: E402


def _no_open(*a, **kw):
    raise AssertionError("device_present opened a device")


fido2.hid.CtapHidDevice.list_devices = staticmethod(_no_open)
fido2.hid.open_connection = _no_open
fido2.hid.list_descriptors = lambda: []
assert qk.device_present() is False
fido2.hid.list_descriptors = lambda: (_ for _ in ()).throw(OSError("no hid"))
assert qk.device_present() is False


def Desc(vid, pid):
    return type("D", (), {"vid": vid, "pid": pid})


fido2.hid.list_descriptors = lambda: [Desc(1, 2), Desc(qk.VID, qk.PID)]
assert qk.device_present() is True
print("device_present")

# ---- OTP reset: without the PIN, button confirmation
class OathCard:
    def __init__(self, sw):
        self.sw, self.sent = sw, []

    def select(self, aid):
        assert aid == qk.AID_OATH
        return b"", 0x9000

    def send(self, cla, ins, p1, p2, data=b"", check=True):
        self.sent.append((ins, p1, p2))
        return b"", self.sw


c = OathCard(0x9000)
qk.Card = lambda: c
qk.oath_reset()
assert c.sent == [(0x04, 0xDE, 0xAD)]
qk.Card = lambda: OathCard(0x6982)
fails(qk.oath_reset, "not confirmed")
print("OTP reset: INS 04 DE AD, not confirmed reported")


# ---- OTP unlock: the device PIN in VERIFY (INS 20), after a look at the state
class PinCard(OathCard):
    def __init__(self, state, answer=0x9000):
        super().__init__(state)
        self.answer, self.pins = answer, []

    def send(self, cla, ins, p1, p2, data=b"", check=True):
        if data:
            self.pins.append(data)
            return b"", self.answer
        return super().send(cla, ins, p1, p2, data, check)


c = PinCard(0x63C8)
qk.Card = lambda: c
assert qk.Oath().unlock("314159") and c.sent == [(0x20, 0, 0)] and c.pins == [b"314159"]
for state, text in ((0x6D00, "too old"), (0x6982, "too old"), (0x6985, "factory PIN"), (0x6983, "PIN blocked")):
    c = PinCard(state)
    qk.Card = lambda: c
    fails(lambda: qk.Oath().unlock("314159"), text)
    assert c.pins == [], "the PIN must not be sent"
qk.Card = lambda: PinCard(0x63C8, 0x63C7)
fails(lambda: qk.Oath().unlock("000000"), "wrong PIN, 7 tries left")
print("OTP unlock: PIN sent, old firmware, factory PIN, blocked and wrong PIN reported")
# ---- manifest signature
manifest = b'{"version": "1.4.0"}\n'
with tempfile.TemporaryDirectory() as d:
    def release(sig, body=manifest):
        open(os.path.join(d, "manifest.json"), "wb").write(body)
        sig_path = os.path.join(d, "manifest.json.sig")
        if sig is None:
            if os.path.exists(sig_path):
                os.remove(sig_path)
        else:
            open(sig_path, "wb").write(sig)
        return lambda: qk.manifest_check(d)

    release(rel_key.sign(manifest))()
    fails(release(rel_key.sign(manifest), manifest.replace(b"4", b"5")), "invalid signature")
    fails(release(other_key.sign(manifest)), "invalid signature")
    fails(release(rel_key.sign(manifest)[:63]), "invalid signature")
    fails(release(rel_key.sign(manifest) + b"\0"), "invalid signature")
    fails(release(None), "not signed")
print("manifest signature: valid, changed manifest, other key, 63/65 bytes, unsigned refused")
print("QK TOOLS TEST DONE")
