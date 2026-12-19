"""在一次性 Linux 目录测试 Relay 的授权文件更新逻辑，不使用主机上的 SSH 账号。"""
import base64
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest


def sample_blob(byte):
    """构造只用于行解析的公开测试数据，不生成或读取任何用户的私钥。"""
    def encode(data):
        return struct.pack(">I", len(data)) + data

    blob = encode(b"ssh-ed25519") + encode(bytes([byte]) * 32)
    return base64.b64encode(blob).decode("ascii")


OLD, NEW = sample_blob(11), sample_blob(22)
LINE = "ssh-ed25519 " + NEW + " Relay"
PRIOR = "ssh-ed25519 " + OLD + " old-key"
PRELUDE = """
import pwd,sys,os,types
root = os.environ["RELAY_TEMPORARY_TEST_HOME"]
if not root.startswith("/tmp/relay-fixture-") or not os.path.isfile(os.path.join(root, "fixture-only")):
    sys.exit(91)
pwd.getpwuid = lambda uid: types.SimpleNamespace(pw_dir=root, pw_name="testuser")
"""


@unittest.skipUnless(sys.platform == "linux", "需要 Linux 文件系统和目录锁")
class AuthorizationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(__file__).resolve().parents[1] / "src/tunnel/provision.rs"
        body = source.read_text(encoding="utf8").split('const MANAGE: &str = r##"', 1)[1].split('"##;', 1)[0]
        argv = shlex.split(body)
        if argv[:4] != ["python3", "-I", "-S", "-c"] or len(argv) != 5 or "pwd.getpwuid(uid)" not in argv[4]:
            raise RuntimeError("远端指令或主目录选择方式已变更，请先检查隔离条件")
        cls.command = [sys.executable, "-I", "-S", "-c", PRELUDE + argv[4]]

    def exercise(self, prepare, want, original="", user="testuser", count=1):
        with tempfile.TemporaryDirectory(prefix="relay-fixture-", dir="/tmp") as home:
            root = Path(home)
            (root / "fixture-only").touch()
            auth = root / ".ssh" / "authorized_keys"
            other = root / "ordinary-file"
            other.write_bytes(b"unchanged")
            if prepare != "fresh":
                auth.parent.mkdir(mode=0o700)
                if prepare == "link":
                    auth.symlink_to(other)
                elif prepare == "hardlink":
                    os.link(other, auth)
                elif prepare == "ssh-mode":
                    auth.parent.chmod(0o777)
                elif prepare == "file-mode":
                    auth.write_text(PRIOR)
                    auth.chmod(0o666)
                elif prepare == "secondary":
                    (auth.parent / "authorized_keys2").write_text(LINE)
                elif prepare == "linked-dir":
                    auth.parent.rmdir()
                    auth.parent.symlink_to(root / "missing")
                else:
                    auth.write_bytes(prepare.encode("utf-8"))
                    auth.chmod(0o600)
            before = auth.read_bytes() if auth.exists() else None
            payload = json.dumps(dict(line=LINE, user=user, old=original)).encode()
            env = {"PATH": "/usr/bin:/bin", "RELAY_TEMPORARY_TEST_HOME": home}
            children = []
            try:
                for _ in range(count):
                    p = subprocess.Popen(self.command, env=env, stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    children.append(p)
                    p.stdin.write(payload)
                    p.stdin.close()
                codes = []
                for child in children:
                    code = child.wait(timeout=10)
                    self.assertEqual(child.stderr.read(), b"")
                    if code == 0:
                        self.assertEqual(child.stdout.read(), b"relay-key-added\n")
                    codes.append(code)
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                    child.wait()
                    child.stdin.close()
                    child.stderr.close()
                    child.stdout.close()
            self.assertEqual(other.read_bytes(), b"unchanged")
            self.assertEqual(sorted(codes), [want] + [23] * (count - 1))
            after = auth.read_bytes() if auth.exists() else None
            if 0 in codes:
                prefix = before or b""
                sep = b"\n" if prefix and not prefix.endswith(b"\n") else b""
                self.assertEqual(after, prefix + sep + LINE.encode() + b"\n")
                self.assertEqual(auth.stat().st_mode & 0o777, 0o600)
                self.assertEqual(auth.parent.stat().st_mode & 0o777, 0o700)
            else:
                self.assertEqual(before, after)

    def test_24_authorization_scenarios(self):
        cases = [
            ("fresh", 0), ("", 0), (PRIOR + "\n", 0, OLD), (PRIOR, 0, OLD),
            ("# 中文\r\n" + PRIOR + "\r\n", 0, OLD), (LINE + "-v2", 23),
            ("restrict " + LINE, 23), ("secondary", 23), ("restrict " + PRIOR, 24, OLD),
            ("", 24, OLD), (PRIOR, 21, "", "different-account"), ("file-mode", 22),
            ("ssh-mode", 22), ("link", 22), ("hardlink", 22), ("linked-dir", 22),
            ("# " + PRIOR, 24, OLD), ("fresh", 0, "", "testuser", 8), (PRIOR + " " + NEW, 0),
            ('command="echo two words" ' + PRIOR, 24, OLD),
            ('command="echo two words" ' + LINE, 23),
            ("ssh-ed25519 " + sample_blob(23) + " " + OLD, 24, OLD),
            ("ssh-ed25519 " + sample_blob(23) + " " + OLD + "\n" + PRIOR, 0, OLD),
            ("  \t" + LINE, 23),
        ]
        self.assertEqual(len(cases), 24)
        for number, case in enumerate(cases, 1):
            with self.subTest(case=number):
                self.exercise(*case)


if __name__ == "__main__":
    unittest.main(verbosity=2)
