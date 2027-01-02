import hashlib
from pathlib import Path
import subprocess
import tempfile


with tempfile.TemporaryDirectory() as store:
    def run(*args, data=b"", status=0, profile="regular"):
        p = subprocess.run(["build/pinned", profile, "reverse", "reverse",
                            digest, store, *args], input=data, capture_output=True, timeout=10)
        assert p.returncode == status, (p.returncode, p.stderr)
        if status:
            assert not p.stdout
        return p.stdout

    action = ["call-buffer", "reverse_blocking"]
    for name in ["probe", "reverse"]:
        image = Path("build", name + ".so")
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        run("install", image)
        run(*action, "0", profile="tenant", status=1)
        run(*action, "1", status=64)
        run(*action, "00", status=64)
        run(*action, "0", data=b"x", status=64)
        if name == "probe":
            run(*action, "0", status=99)

    for data in [b"", b"\x00\xff\x80", bytes(range(256)) * 4096]:
        result = run(*action, str(len(data)), data=data)
        assert result == len(data).to_bytes(4, "little") + data[::-1]
    run(*action, "1048577", data=bytes(1048577), status=6)
    run("call-bytes", "reverse_blocking", "0", status=5)
