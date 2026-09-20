CC ?= cc
PKG_CONFIG ?= pkg-config
VERSION := $(strip $(file <VERSION))
CFLAGS ?= -O2
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic
CPPFLAGS += -DENCLOSURE_MONITOR_VERSION=\"$(VERSION)\"
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags libatasmart libsystemd)
CPPFLAGS += $(shell $(PKG_CONFIG) --cflags libzfs | sed 's/-I/-isystem /g')
LDLIBS += $(shell $(PKG_CONFIG) --libs libatasmart libsystemd libzfs)
SOURCES := enclosure-monitor.c drive_parser.c daemon_support.c alert_logic.c \
	ses_parser.c
TEST_BINS := tests/test_drive_parser tests/test_daemon_support \
	tests/test_alert_logic tests/test_ses_parser

.PHONY: all clean deb test

all: enclosure-monitor

enclosure-monitor: $(SOURCES) VERSION
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

tests/test_drive_parser: tests/test_drive_parser.c drive_parser.c drive_parser.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ \
		tests/test_drive_parser.c drive_parser.c

tests/test_daemon_support: tests/test_daemon_support.c daemon_support.c \
		daemon_support.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ \
		tests/test_daemon_support.c daemon_support.c \
		$(shell $(PKG_CONFIG) --libs libsystemd)

tests/test_alert_logic: tests/test_alert_logic.c alert_logic.c alert_logic.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ \
		tests/test_alert_logic.c alert_logic.c

tests/test_ses_parser: tests/test_ses_parser.c ses_parser.c ses_parser.h \
		tests/fixtures/synthetic_live_temperature_fixture.h
	$(CC) $(CFLAGS) -I. $(LDFLAGS) -o $@ \
		tests/test_ses_parser.c ses_parser.c

test: $(TEST_BINS)
	@for test_binary in $(TEST_BINS); do ./$$test_binary; done

deb:
	dpkg-buildpackage --no-sign -b

clean:
	rm -f enclosure-monitor $(TEST_BINS)
