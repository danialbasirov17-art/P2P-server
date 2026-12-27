CC ?= cc
CPPFLAGS += -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -D_GNU_SOURCE -Isrc
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -Werror
LDLIBS += -lssl -lcrypto -lpthread

BIN := build/p2p
SOURCES := src/main.c src/tracker.c src/peer.c src/util.c
OBJECTS := $(SOURCES:.c=.o)

.PHONY: all clean
all: $(BIN)

$(BIN): $(OBJECTS) | build
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS) $(LDLIBS)

build:
	mkdir -p $@

src/%.o: src/%.c src/p2p.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJECTS) $(BIN)
