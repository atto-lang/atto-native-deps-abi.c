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
The local store uses atomic replacement and the call rechecks the digest while
copying into a private memfd, seals it and passes it to a fresh helper process.

## ABI v1 preview

See [abi.h](include/atto/native/abi.h). Build an adapter with one C linkage
entry point `atto_dep_query_v1` returning an immutable module descriptor.
Static hosts can use distinct query function names in the grant. Each table
has 1–256 uniquely named exports. Package and export identifiers match
`[a-z_][a-z_0-9]{0,62}`. The only signature so far takes two signed 64-bit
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
