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
