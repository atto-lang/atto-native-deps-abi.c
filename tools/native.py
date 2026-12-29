"""Local trusted-host demonstration. The lock must come from the operator."""
import argparse
from pathlib import Path
import platform
import re
import subprocess
import tomllib

HOST = Path(__file__).resolve().parents[1] / "build" / "pinned"


def approved(args):
    if args.profile != "regular" or args.allow_native != args.package:
        raise ValueError("native access denied")
    if not re.fullmatch("[a-z_][a-z_0-9]{0,62}", args.package):
        raise ValueError("invalid name")
    with args.lock.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("invalid lock")
    lock = tomllib.loads(data.decode("utf8"))
    if (set(lock) != {"package", "target", "sha256", "abi"} or
            lock["package"] != args.package or lock["abi"] != "1.0" or
            lock["target"] != "linux-" + platform.machine() or
            not re.fullmatch("[0-9a-f]{64}", str(lock["sha256"])) or
            not isinstance(lock["sha256"], str)):
        raise ValueError("invalid lock")
    return lock["sha256"]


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
    if args.action == "install":
        args.store.mkdir(mode=0o700, parents=True, exist_ok=True)
        action = ["install", args.artifact]
    else:
        if not re.fullmatch("[a-z_][a-z_0-9]{0,62}", args.export):
            raise ValueError("invalid export")
        action = ["call", args.export, *map(str, args.values)]
    result = subprocess.run([HOST, args.profile, args.allow_native, args.package,
                             digest, args.store, *action], env={})
    return 1 if result.returncode == 64 else result.returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
