#!/bin/sh
set -eu
store=$(mktemp -d)
trap 'rm -rf "$store"' EXIT
deny() {
    status=0
    "$@" >/dev/null 2>&1 || status=$?
    test "$status" = "$expected"
}
for item in 'math maximum 42' 'checked divide 7' 'bits xor_pair 44'; do
    set -- $item
    hash=$(sha256sum "build/$1.so" | cut -d' ' -f1)
    expected=1
    deny build/pinned tenant "$1" "$1" "$hash" "$store" install build/probe.so
    deny build/pinned regular other "$1" "$hash" "$store" install build/probe.so
    expected=64
    deny build/pinned regular "$1" "$1" "$hash" "$store" install build/probe.so
    test ! -e "$store/$hash"
    for attempt in 1 2; do
        build/pinned regular "$1" "$1" "$hash" "$store" install "build/$1.so"
    done
    test "$(build/pinned regular "$1" "$1" "$hash" "$store" call "$2" 42 6)" = "$3"
    expected=1
    deny build/pinned tenant "$1" "$1" "$hash" "$store" call "$2" 42 6
    expected=64
    cp build/probe.so "$store/$hash"
    deny build/pinned regular "$1" "$1" "$hash" "$store" call "$2" 42 6
    deny build/pinned regular "$1" "$1" "$hash" "$store" install "build/$1.so"
    rm "$store/$hash"
    ln -s "$PWD/build/$1.so" "$store/$hash"
    deny build/pinned regular "$1" "$1" "$hash" "$store" call "$2" 42 6
done

# A dependency exports a valid math descriptor. The primary image has none.
echo 'int wrapper(void) { return 0; }' > "$store/wrapper.c"
cc -shared -fPIC "$store/wrapper.c" -Wl,--no-as-needed "$PWD/build/math.so" -o "$store/wrapper.so"
hash=$(sha256sum "$store/wrapper.so" | cut -d' ' -f1)
build/pinned regular math math "$hash" "$store" install "$store/wrapper.so"
expected=4
deny build/pinned regular math math "$hash" "$store" call maximum 1 42
expected=64
truncate -s 268435457 "$store/large"
deny build/pinned regular math math "$hash" "$store" install "$store/large"
mkfifo "$store/pipe"
deny timeout 2 build/pinned regular math math "$hash" "$store" install "$store/pipe"
chmod 755 "$store"
deny build/pinned regular math math "$hash" "$store" install "$store/wrapper.so"

chmod 700 "$store"
hash=$(sha256sum build/bytes.so | cut -d' ' -f1)
build/pinned regular bytes bytes "$hash" "$store" install build/bytes.so
byte_call() {
    build/pinned "$1" bytes bytes "$hash" "$store" call-bytes sum "$2"
}
test "$(printf '\000\377\200\012' | byte_call regular 4)" = 393
test "$(byte_call regular 0 </dev/null)" = 0
test "$(head -c 16777216 /dev/zero | byte_call regular 16777216)" = 0
expected=64
for n in -1 +1 00 01 ' 1' 16777217 18446744073709551616; do
    deny byte_call regular "$n" </dev/null
done
# Probe exits 99 on load. Invalid frames and tenant calls must never reach it.
hash=$(sha256sum build/probe.so | cut -d' ' -f1)
build/pinned regular bytes bytes "$hash" "$store" install build/probe.so
printf abc | deny byte_call regular 2
printf abc | deny byte_call regular 4
expected=1
printf abc | deny byte_call tenant 3
expected=99
printf abc | deny byte_call regular 3
