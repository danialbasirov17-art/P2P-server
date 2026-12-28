CC ?= cc
CPPFLAGS += -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -D_GNU_SOURCE -Isrc
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Werror
LDLIBS += -lssl -lcrypto -lpthread

BIN := build/p2p
SOURCES := src/main.c src/tracker.c src/peer.c src/util.c
OBJECTS := $(SOURCES:.c=.o)

.PHONY: all clean test-blackbox
all: $(BIN)

$(BIN): $(OBJECTS) | build
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS) $(LDLIBS)

build:
	mkdir -p $@

src/%.o: src/%.c src/p2p.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

build/tracker_blackbox: tests/tracker_blackbox.c src/util.o src/p2p.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/tracker_blackbox.c src/util.o $(LDLIBS)

test-blackbox: $(BIN) build/tracker_blackbox
	./build/tracker_blackbox "$(or $(CERT),cert.pem)" "$(or $(KEY),key.pem)" "$(or $(CA),ca.pem)"

clean:
	rm -f $(OBJECTS) $(BIN) build/tracker_blackbox
