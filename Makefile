CC ?= cc
PKG_CONFIG ?= pkg-config
VERSION := $(strip $(file <VERSION))
CFLAGS ?= -O2
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic
CPPFLAGS += -DENCLOSURE_MONITOR_VERSION=\"$(VERSION)\"
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags libatasmart libsystemd)
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags libzfs | sed 's/-I/-isystem /g')
LDLIBS += $(shell $(PKG_CONFIG) --libs libatasmart libsystemd libzfs)

.PHONY: all clean

all: enclosure-monitor

enclosure-monitor: enclosure-monitor.c VERSION
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f enclosure-monitor
