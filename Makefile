CC ?= cc
PYTHON ?= python3
CPPFLAGS += -D_GNU_SOURCE -Isrc -Ibuild
CFLAGS ?= -O2
CFLAGS += -std=c17 -Wall -Wextra -Wpedantic -Werror
SOURCES = src/main.c src/monitor.c src/linux.c src/wireguard.c src/http.c
HEADERS = src/monitor.h build/assets.h

.PHONY: all static test test-core test-web test-linux test-http-core test-http test-capture sanitize clean
all: iftop-webui

build/assets.h: web/index.html web/style.css web/app.js tools/embed.py
	$(PYTHON) tools/embed.py $@

iftop-webui: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

static: iftop-webui-static
iftop-webui-static: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) -static $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

build/test-monitor: tests/test_monitor.c src/monitor.c src/monitor.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_monitor.c src/monitor.c $(LDFLAGS) $(LDLIBS) -o $@

test-core: build/test-monitor
	./build/test-monitor

test-web:
	node tests/test_web.js

build/test-linux: tests/test_linux.c src/linux.c src/wireguard.c src/monitor.c src/monitor.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_linux.c src/monitor.c $(LDFLAGS) $(LDLIBS) -o $@

test-linux: build/test-linux
	./build/test-linux

build/test-http: tests/test_http.c src/http.c src/linux.c src/wireguard.c src/monitor.c $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_http.c src/linux.c src/wireguard.c src/monitor.c $(LDFLAGS) $(LDLIBS) -o $@

test-http-core: build/test-http
	./build/test-http

test-http: iftop-webui
	$(PYTHON) tests/test_runtime.py

test-capture: iftop-webui
	unshare --user --map-root-user --net $(PYTHON) tests/test_capture.py

test: test-core test-linux test-http-core test-web test-http

sanitize: build/assets.h
	$(CC) $(CPPFLAGS) -std=c17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer tests/test_monitor.c src/monitor.c -o build/test-monitor-sanitize
	./build/test-monitor-sanitize
	$(CC) $(CPPFLAGS) -std=c17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer tests/test_linux.c src/monitor.c -o build/test-linux-sanitize
	./build/test-linux-sanitize
	$(CC) $(CPPFLAGS) -std=c17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer tests/test_http.c src/linux.c src/wireguard.c src/monitor.c -o build/test-http-sanitize
	./build/test-http-sanitize
	$(CC) $(CPPFLAGS) -std=c17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer $(SOURCES) -o build/iftop-webui-sanitize
	MONITOR_BINARY=build/iftop-webui-sanitize $(PYTHON) tests/test_runtime.py

clean:
	rm -rf build iftop-webui iftop-webui-static
