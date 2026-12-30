"""Run against the pinned helper and the existing constructor probe."""
from hashlib import sha256
from pathlib import Path
from struct import pack
from subprocess import run
from tempfile import TemporaryDirectory


def frame(data):
    return pack('<I', len(data)) + data


with TemporaryDirectory() as directory:
    for name in ('bytes', 'probe'):
        image = Path('build', name + '.so')
        digest = sha256(image.read_bytes()).hexdigest()
        args = ['build/pinned', 'regular', 'bytes', 'bytes', digest, directory]
        run([*args, 'install', image], check=True, timeout=5)

        def check(data, status, output=b'', profile='regular', symbol='sum'):
            p = run([args[0], profile, *args[2:], 'serve-bytes', symbol],
                    input=data, capture_output=True, timeout=8)
            assert (p.returncode, p.stdout) == (status, output), p.stderr

        check(frame(b'abc'), 1, profile='tenant')
        check(b'', 0)
        check(b'\x01', 64)
        check(pack('<I', 16777217), 64)
        check(frame(b'x')[:-1], 64)
        check(frame(b''), 2, symbol='../x')
        if name == 'probe':
            check(frame(b''), 99)
        else:
            check(frame(b''), 5, symbol='missing')
            check(frame(b'\x00\xff') + frame(b'') + frame(b'\x01'), 0,
                  b'0 255\n0 0\n0 1\n')
            check(frame(b'\x80') + b'\x00', 64, b'0 128\n')
            check(frame(bytes(16777216)), 0, b'0 0\n')
