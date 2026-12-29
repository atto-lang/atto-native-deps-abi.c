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
