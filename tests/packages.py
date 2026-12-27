import hashlib
from pathlib import Path
import platform
import subprocess
import tempfile


def run(*args, profile="regular", grant=None, status=0, error=None):
    p = subprocess.run(["python3", "tools/native.py", "--profile", profile,
                        "--allow-native", grant or name, "--lock", lock,
                        "--store", store, name, *args], capture_output=True, text=True)
    assert p.returncode == status, p
    if error:
        assert error in p.stderr and not p.stdout, p
    return p.stdout.strip()


with tempfile.TemporaryDirectory() as d:
    store = Path(d) / "store"
    lock = Path(d) / "lock.toml"
    for name, export, expected in [("math", "maximum", "42"),
                                   ("checked", "divide", "7"),
                                   ("bits", "xor_pair", "44")]:
        artifact = Path("build") / (name + ".so")
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        run("install", artifact, profile="tenant", status=1, error="access denied")
        run("install", artifact, grant="other", status=1, error="access denied")
        data = (f'package = "{name}"\nabi = "1.0"\nsha256 = "{digest}"\n'
                f'target = "linux-{platform.machine()}"\n')
        lock.write_text(data.replace("linux-", "other-"))
        run("install", artifact, status=1, error="invalid lock")
        lock.write_text(data)
        run("install", "build/probe.so", status=1, error="digest mismatch")
        run("install", artifact)
        args = ("call", export, "42", "6")
        run(*args, profile="tenant", status=1, error="access denied")
        assert run(*args) == expected
        run("call", "absent", "1", "2", status=5, error="native status 5")
        if name == "checked":
            for x, y in [("1", "0"), (str(-2**63), "-1")]:
                run("call", export, x, y, status=6, error="native status 6")
        (store / digest).write_bytes(Path("build/probe.so").read_bytes())
        run(*args, status=1, error="digest mismatch")
        print(name, export, expected, "passed")
