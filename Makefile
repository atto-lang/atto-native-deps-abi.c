WARN = -Wall -Wextra -Werror -Iinclude
C = $(CC) -std=c17 $(WARN) -O2 $(EXTRA)
ARCH = $(shell uname -m)
.PHONY: all test sanitize
all:
	@mkdir -p build
	$(C) src/abi.c tools/pinned.c -ldl -lcrypto -o build/pinned
	$(C) src/abi.c tools/host.c -ldl -o build/host
	$(C) -shared -fPIC examples/math.c -o build/math.so
	$(CXX) -std=c++17 $(WARN) -shared -fPIC examples/checked.cpp -o build/checked.so
	$(C) -shared -fPIC examples/bits.c examples/$(ARCH).S -o build/bits.so
test: all
	$(C) -shared -fPIC examples/rotate.c examples/rotate.S -o build/rotate.so
	$(C) -DATTO_STATIC_ONLY src/abi.c examples/rotate.c examples/rotate.S tests/rotate.c -o build/rotate
	./build/rotate
	! nm -D --defined-only build/rotate.so | grep -w rotate_octets
	$(C) -shared -fPIC examples/reverse.c -o build/reverse.so
	$(C) -DATTO_STATIC_ONLY src/abi.c examples/reverse.c tests/buffer.c -o build/buffer
	./build/buffer
	$(C) -DATTO_TENANT_ONLY src/abi.c tests/buffer.c -o build/tenant-buffer
	./build/tenant-buffer
	$(C) -shared -fPIC examples/bytes.c -o build/bytes.so
	$(C) src/abi.c examples/bytes.c tests/bytes.c -ldl -o build/bytes
	./build/bytes
	$(C) -DATTO_TENANT_ONLY src/abi.c tests/bytes.c -o build/tenant-bytes
	./build/tenant-bytes
	$(C) -DATTO_STATIC_ONLY src/abi.c tests/static.c examples/math.c -o build/static
	./build/static
	$(C) -DATTO_TENANT_ONLY src/abi.c tests/static.c -o build/tenant
	./build/tenant
	! nm -u build/tenant | grep -E 'dlopen|dlsym|dlclose'
	$(C) -shared -fPIC tests/probe.c -o build/probe.so
	$(C) src/abi.c tests/deny.c -ldl -o build/deny
	./build/deny
	rc=0; ./build/deny positive || rc=$$?; test $$rc = 99
	python3 tests/buffer.py
	sh tests/pinned.sh
	python3 tests/worker.py
	sh tests/bind.sh
	python3 tests/packages.py
sanitize:
	$(MAKE) test EXTRA="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -no-pie"

# Optional real-library qualification. Requires SQLite and zstd development files.
ARCHIVE_LIBS ?= -lsqlite3 -lzstd
.PHONY: archive
archive: all
	$(C) $(CPPFLAGS) -fPIC -shared examples/archive/archive.c -Wl,-z,defs $(ARCHIVE_LIBS) -o build/archive.so
	$(C) $(CPPFLAGS) -DATTO_STATIC_ONLY tests/archive.c src/abi.c $(ARCHIVE_LIBS) -o build/archive-test
	./build/archive-test

.PHONY: persistent
persistent: all
	$(C) $(CPPFLAGS) -fPIC -shared examples/archive/persistent.c -Wl,-z,defs $(ARCHIVE_LIBS) -o build/archive_store.so
	$(C) $(CPPFLAGS) -DATTO_STATIC_ONLY tests/persistent.c src/abi.c $(ARCHIVE_LIBS) -o build/persistent-test
	./build/persistent-test
