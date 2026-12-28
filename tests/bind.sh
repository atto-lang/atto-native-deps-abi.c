#!/bin/sh
set -eu
store=$(mktemp -d)
trap 'rm -rf "$store"' EXIT
generate() { node tools/bind.mjs "$@" > "$store/adapter.c"; }
reject() { if generate "$@" 2>/dev/null; then exit 1; fi; }
reject math ../plain.h maximum
reject math plain.h maximum maximum
reject math plain.h 'f();'
reject math plain.h
generate math plain.h maximum minimum
cc -Iinclude -Iexamples -std=c17 -Werror -Wstrict-prototypes -fPIC -shared -Wl,-z,defs \
    "$store/adapter.c" examples/plain.c -o "$store/generated.so"
hash=$(sha256sum "$store/generated.so" | cut -d' ' -f1)
host() { build/pinned regular math math "$hash" "$store" "$@"; }
host install "$store/generated.so"
test "$(host call maximum -9 42)" = 42
test "$(host call minimum -9 42)" = -9
generate math bad.h maximum
for decl in 'int32_t maximum(int64_t,int64_t);' 'int64_t maximum(int64_t*,int64_t);' \
  'int64_t maximum(int64_t, ...);' 'int64_t maximum();' '#define maximum(a,b) a'; do
    echo "$decl" > "$store/bad.h"
    if cc -Iinclude -std=c17 -Wstrict-prototypes -Werror -fsyntax-only "$store/adapter.c" 2>/dev/null; then
        exit 1
    fi
done
