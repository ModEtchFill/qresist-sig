# Native qsignify: liboqs (ML-DSA).
#
# liboqs is expected at ../third_party/liboqs (see scripts/build-liboqs.sh),
# or set LIBOQS=/path/to/prefix.

CC ?= cc
LIBOQS ?= $(abspath $(CURDIR)/../third_party/liboqs)

CFLAGS ?= -O2 -g
CFLAGS += -Wall -Wextra -Wpedantic -I$(LIBOQS)/include
LDFLAGS += -L$(LIBOQS)/lib -Wl,-rpath,$(LIBOQS)/lib
LDLIBS += -loqs -lcrypto

all: qsignify

qsignify: qsignify.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

test: qsignify
	../tests/run.sh

clean:
	rm -f qsignify

.PHONY: all test clean
