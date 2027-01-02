# atto-native-deps-abi.c

Experimental C17 interface for trusted native dependencies in regular Atto runtimes.
Tenant VMs must reject native dependencies, including transitive and statically linked code.
[atto-spec](https://github.com/atto-lang/atto-spec) owns language semantics.

## Run on Linux

Use GNU Make, GCC/G++, Python 3.11+, procfs and executable sealed memfd support.
The assembly examples target x86-64 and AArch64 Linux. Run from the repo root.

```sh
make test
make sanitize
```

The host is a standalone reference tool. For this locally built example only,
generate the lock from the build output. For distribution, obtain the digest
from a trusted release independently of the downloaded artifact.

```sh
make
cat > build/math.lock <<LOCK
package = "math"
abi = "1.0"
target = "linux-$(uname -m)"
sha256 = "$(sha256sum build/math.so | cut -d' ' -f1)"
LOCK
python3 tools/native.py --profile regular --allow-native math --lock build/math.lock math install build/math.so
python3 tools/native.py --profile regular --allow-native math --lock build/math.lock math call maximum 42 6
```

Expected output is 42. Try the same call with `--profile tenant` to check denial.
Both CLI paths use build/pinned, a private store and sealed snapshots.
Installation never replaces an existing digest. Calls recheck the image hash.
The helper rejects empty images and enforces a 256 MiB limit even while copying.
The Linux loader requires the primary image to define the query function itself.
This check occurs after loading, so transitive code must still be trusted.

## ABI v1 preview

See [abi.h](include/atto/native/abi.h). Build an adapter with one C linkage
entry point `atto_dep_query_v1` returning an immutable module descriptor.
Static hosts can use distinct query function names in the grant. Each table
has 1–256 uniquely named exports. Package and export identifiers match
`[a-z_][a-z_0-9]{0,62}`. The scalar signature takes two signed 64-bit
integers and a borrowed result pointer. Return zero after writing the result.
The host discards output on failure. No exception may cross the boundary.
All descriptors must stay valid until unload. No retained pointers, background
work, callbacks, delayed cleanup or concurrent use of the loader are supported.
Use one fresh helper per dynamic call to avoid stale loader state and fd reuse.
For static hosts compile src/abi.c with ATTO_STATIC_ONLY and bind a trusted query.

## Trust boundary

Only trusted host code may construct a grant, choose a profile, supply a lock,
control the store or invoke the helper. Keep the fd open and unchanged through
the call. The C API checks seals, not provenance. The helper has OS privileges
of the invoking user. A digest covers only the primary image. The system loader,
transitive libraries, search paths and constructors must all be trusted.
Descriptor checks occur after loading and cannot sandbox machine code.

Build tenant hosts with ATTO_TENANT_ONLY and exclude native libraries, build
hooks and the helper entirely. Static constructors can run before main.
The flags here exercise host policy. They are not an enforcement mechanism
against a user who can launch arbitrary processes.

## Integration status

This repository does not yet implement Atto source imports or modify any compiler.
Before enabling them, atto-package.rs must reject tenant dependency graphs before
build hooks, and every backend must reject native imports, assembly, prelinked
images and cached native artifacts in tenant mode. Regular runtimes need
host-owned grants, generated typed adapters and scheduling for blocking calls.
Long-lived handles and upgrades need generation leases from atto-native-hotload.c.

## Compiled Linux package helper

Install libcrypto development headers before make. The build/pinned helper
accepts a grant from a trusted operator or atto-package after graph checks.
Use a private 0700 directory on a filesystem supporting O_TMPFILE and linkat.
Supply the SHA-256 from a trusted release for the current architecture.

```sh
mkdir -p -m 700 build/private
hash=$(sha256sum build/math.so | cut -d' ' -f1)
build/pinned regular math math "$hash" build/private install build/math.so
build/pinned regular math math "$hash" build/private call maximum 42 6
```

Arguments are profile, granted package, requested package, digest, store and
operation. This helper trusts its launcher and cannot be exposed to a tenant.
It checks the sealed snapshot on every call. A conflicting store entry fails
closed. Only the primary artifact is pinned. The host must separately trust
its dependencies. The Python examples remain standalone demonstrations.

## Generate a scalar adapter from a C header

Use Node 22+ for generation and make test. Select the exports explicitly.
The target C compiler checks the resolved declarations. Build only trusted
headers with strict prototypes and require complete symbol resolution.

```sh
node tools/bind.mjs math plain.h maximum minimum > build/adapter.c
cc -Iinclude -Iexamples -std=c17 -Werror -Wstrict-prototypes -fPIC -shared -Wl,-z,defs \
   build/adapter.c examples/plain.c -o build/generated.so
```

This handles total C functions of type int64_t(int64_t, int64_t) only.
The adapter borrows the result slot for one synchronous call. It never stores
the pointer. Fallible calls, pointer ownership, retained callbacks and C++
exceptions require handwritten adapters or a future ABI. Never use this tool
to build headers from tenant projects.

## Borrowed bytes preview

Minor 0 scalar descriptors retain their original layout. Minor 1 modules
return the base field of an atto_bytes_module_v1 with struct_size set to
the full extension size. The combined export count is limited to 256 and
names must be unique across both tables. Older runtimes reject minor 1.

See examples/bytes.c. Call atto_call_bytes with a linked query or a sealed
descriptor, a symbol, a pointer to an atto_bytes_v1 and a result slot. The
host owns the view and backing allocation and keeps both valid and unchanged
for the synchronous call. The library must never write, retain, free or
forward the view. A null data pointer is allowed only for zero length.
Length is in bytes, with a 16 MiB maximum. Embedded zeroes are ordinary data.
The result is a signed 64-bit integer and is written only on success.

This is a trusted foreign-code contract. There is no runtime enforcement
of pointer retention inside C. Do not send raw pointers to the package helper,
another actor or a tenant. See Binary input below for the host protocol.

## SQLite and zstd integration example

Install the SQLite and zstd development packages and run `make archive`.
The archive adapter compresses a deterministic binary payload, inserts it in
an in-memory SQLite transaction, reads and decompresses the stored blob,
compares every byte and commits. It returns the verified length. Inputs are
1 through 1048576 bytes and compression levels 1 through 9. The adapter owns
all allocations, statements and the connection for one synchronous call.
The tests force rollback after insert and after corrupting a stored blob.

The host must trust the system SQLite and zstd shared libraries. The package
digest pins only archive.so. No database survives the invocation. See
examples/archive/main.atto for the scalar guest and the native-deps directory
in atto-source.llvm for the cross-repository qualification script.

## Persistent archive fixture

Run `make persistent` with SQLite 3.31+ and zstd development files. This
builds archive_store.so and tests the database adapter. The operator must
supply a stable private working directory (owned by the effective user with
mode 0700), separate from the package store. SQLite uses events.db there.
The directory and database must remain under exclusive trusted control.

The append.atto example writes a deterministic byte pattern compressed with
zstd and returns the committed row ID. The verify.atto example checks row 1
from a fresh helper. These examples do not accept arbitrary SQL or paths.
Each call owns a connection for its duration. A process-local generation
counter detects stale handles within the loaded adapter. Each committed row
persists across process restarts. No connection or pointer crosses the ABI.
If cancellation races commit, check the database before retrying. Repeating
an append can create another row.

Tests cover stale and double release, generation exhaustion, an occupied slot,
bad ownership boundaries, corrupted blobs, transaction rollback and reopen.
Use only trusted database files. It does not isolate
untrusted native code or authenticate SQL schemas or the underlying libraries.

### Binary input

For a regular host with an admitted package, the pinned helper accepts
`call-bytes SYMBOL LENGTH`. Supply the bytes on stdin and close the stream.
Use canonical decimal lengths from 0 through 16777216. Short input, extra
bytes or a read error prevent loading the image. The host should impose a
deadline because a producer can stall before EOF. The adapter receives one
borrowed view valid only during the call.

`archive_store.append_bytes_blocking` takes 0 through 1048576 bytes and
returns a positive row ID. To check the row after reopening, pass
`verify_bytes_blocking` the ID as eight little-endian bytes followed by the
original payload. Success returns its length, including zero. The adapter
compares decompressed bytes exactly. Treat the input as opaque binary data.

```atto
import store from "native:archive_store";
pub fnc main(Bytes payload): int { return store.append_bytes_blocking(payload); }
```

### Persistent byte worker on Linux

After the same package and digest grant, use `serve-bytes SYMBOL` to keep one
sealed image loaded for a sequence of calls to one export. Each frame starts
with a four-byte unsigned little-endian length followed by that many bytes
(up to 16 MiB). The helper validates the first frame before loading. EOF
between frames ends the session. A partial or oversized frame terminates it.
The helper flushes one ASCII line per response, either `0 INTEGER` on success
or `6 0` on a recoverable module error. Other errors end the process. Reserve
stdout for this protocol. Send one request at a time and enforce a host deadline.

The archive_store fixture's `session_blocking` uses the first byte as an
operation. Send 1 alone to acquire a private connection, 2 followed by bytes
to append, 3 followed by the row ID and expected bytes to verify, and 4 alone
to release. Open and release return 1. The connection generation stays inside
the module. A disconnect unloads the image and the fixture closes any remaining
session on normal unload. Forced process termination can skip cleanup. Check
the database before retrying an interrupted operation.

A worker runs trusted code with host permissions. The manifest, store and
working directory must stay under trusted control. Stop the worker to revoke
a grant or change an image. Tenant hosts must never expose this helper.

### Dependent SQLite statements

The archive session supports one live prepared verifier per connection.
Query features before opening the database if the program needs statements.
An older adapter rejects the query. Do not run earlier writes in that case.

| First byte | Remaining bytes | Successful result |
| --- | --- | --- |
| 8 | Empty | Feature mask with bit 0 set for prepared verification |
| 5 | Empty | Positive statement generation |
| 6 | Generation, row ID, expected payload | Exact payload length |
| 7 | Generation | 1 after finalization |

Both integers in a request occupy eight little-endian bytes each. The
expected payload may be empty and is limited to 1 MiB. Preparation creates
the events table if needed and prepares a fixed SELECT with a bound row ID.
Each comparison resets the statement and clears its bindings. Close the
statement before the connection. Stale generations and parent-first close
requests fail. Generations are unique within one loaded worker image and
retire at INT64_MAX. Never carry a generation into a replacement worker.

## Returning bytes from a trusted module

Minor 2 adds an optional Bytes to Bytes signature. See examples/reverse.c
for a module with only a buffer table. Older runtimes reject this minor.
Set struct_size to the size of the complete atto_buffer_module_v1. Return
the address of base.base. Scalar and integer-returning byte tables can
both be empty. All export names must be distinct across the three tables.

Call atto_call_buffer with a linked query or sealed image, an input view
(up to 16 MiB), caller-owned destination (up to 1 MiB), capacity and a
separate uint64_t length slot. The module borrows zeroed temporary storage
and must set the length even for an empty result. The host copies the
declared prefix only after successful return, length validation and any
dynamic unload. No pointers cross the call lifetime. No retry occurs.
This contract assumes trusted native code that respects the capacity.
It cannot contain arbitrary memory writes by a native module.

After make test, install and call the example on a regular Linux host.

```sh
store=$(mktemp -d)
digest=$(sha256sum build/reverse.so | cut -d' ' -f1)
reverse_host() { build/pinned regular reverse reverse "$digest" "$store" "$@"; }
reverse_host install build/reverse.so
printf abc | reverse_host call-buffer reverse_blocking 3 | od -An -tx1
# 03 00 00 00 63 62 61
```

The one-shot helper expects the exact input length and EOF. Reserve
stdout for a single little-endian uint32 length followed by the result.
Consumers must check successful process exit, the limit, and exact frame
length before publishing any bytes. Apply a host deadline. This command
does not enable buffer results in serve-bytes or tenant builds.

### An assembly-backed byte export

`make test` builds build/rotate.so on Linux x86-64 and AArch64. The C
descriptor in examples/rotate.c checks capacity and calls the hidden
routine in examples/rotate.S. It rotates each input byte left by one bit.
For example, 0x80 becomes 0x01. No borrowed pointer survives the call.

```atto
import codec from "native:rotate_codec";
pub fnc main(Bytes data): Bytes {
    return codec.rotate_left_blocking(data);
}
```

Use the regular host's ABI 1.2 lock with package `rotate_codec`, symbol
`rotate_left_blocking`, signature `bytes->bytes`, the target and the
approved image digest. Install the compiled image through the same host
workflow as reverse.so. The guest imports a named package. Raw assembly
files and paths are never import operands. Tenant builds must omit the
module, checker and launcher.
