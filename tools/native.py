"""Local trusted-host demonstration. The lock must come from the operator."""
import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile
import tomllib

HOST = Path(__file__).resolve().parents[1] / "build" / "host"


def approved(args):
    if args.profile != "regular" or args.allow_native != args.package:
        raise ValueError("native access denied")
    if not re.fullmatch("[a-z_][a-z_0-9]{0,62}", args.package):
        raise ValueError("invalid name")
    lock = tomllib.loads(args.lock.read_text(encoding="utf8"))
    if (set(lock) != {"package", "target", "sha256", "abi"} or
            lock["package"] != args.package or lock["abi"] != "1.0" or
            lock["target"] != "linux-" + platform.machine() or
            not re.fullmatch("[0-9a-f]{64}", str(lock["sha256"])) or
            not isinstance(lock["sha256"], str)):
        raise ValueError("invalid lock")
    return lock["sha256"]


def transfer(source, dest, digest):
    h = hashlib.sha256()
    with source.open("rb") as stream:
        while chunk := stream.read(65536):
            h.update(chunk)
            dest.write(chunk)
    if h.hexdigest() != digest:
        raise ValueError("digest mismatch")
    dest.flush()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", required=True, choices=["regular", "tenant"])
    parser.add_argument("--allow-native")
    parser.add_argument("--lock", type=Path, required=True)
    parser.add_argument("--store", type=Path, default=Path(".native"))
    parser.add_argument("package")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("install").add_argument("artifact", type=Path)
    call = commands.add_parser("call")
    call.add_argument("export")
    call.add_argument("values", type=int, nargs=2)
    args = parser.parse_args()
    digest = approved(args)
    target = args.store / digest
    if args.action == "install":
        args.store.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.store) as directory:
            tmp = Path(directory) / "artifact"
            with tmp.open("xb") as out:
                transfer(args.artifact, out, digest)
            tmp.replace(target)
        return 0
    if not re.fullmatch("[a-z_][a-z_0-9]{0,62}", args.export):
        raise ValueError("invalid export")
    fd = os.memfd_create("atto", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    with os.fdopen(fd, "wb") as out:
        transfer(target, out, digest)
        # Linux UAPI F_ADD_SEALS and SEAL|SHRINK|GROW|WRITE on x86_64/aarch64
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), 0x0f)
        return subprocess.run([HOST, str(fd), args.package, args.export,
                               *map(str, args.values)], pass_fds=(fd,), env={}).returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
