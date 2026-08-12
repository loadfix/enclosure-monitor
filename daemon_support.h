#ifndef DAEMON_SUPPORT_H
#define DAEMON_SUPPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <limits.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef NAME_MAX
#define NAME_MAX 255
#endif

enum daemon_support_uevent_kind {
    DAEMON_SUPPORT_UEVENT_NONE = 0,
    DAEMON_SUPPORT_UEVENT_BLOCK,
    DAEMON_SUPPORT_UEVENT_SCSI,
    DAEMON_SUPPORT_UEVENT_ENCLOSURE,
    DAEMON_SUPPORT_UEVENT_SAS_TOPOLOGY
};

struct daemon_support_watchdog {
    bool enabled;
    uint64_t interval_usec;
    uint64_t ping_interval_usec;
    uint64_t next_ping_deadline_usec;
};

struct daemon_support_uevent {
    char action[16];
    char devpath[PATH_MAX];
    char subsystem[64];
    char devtype[64];
    char devname[NAME_MAX + 1];
    char seqnum[32];
    enum daemon_support_uevent_kind kind;
};

int daemon_support_lock_instance(const char *lock_path);

int daemon_support_notify_ready(const char *status);
int daemon_support_notify_status(const char *status);
int daemon_support_notify_stopping(const char *status);

int daemon_support_watchdog_init(struct daemon_support_watchdog *watchdog);
bool daemon_support_watchdog_is_enabled(
    const struct daemon_support_watchdog *watchdog);
uint64_t daemon_support_watchdog_interval_usec(
    const struct daemon_support_watchdog *watchdog);
int daemon_support_watchdog_maybe_ping(
    struct daemon_support_watchdog *watchdog);

int daemon_support_open_uevent_socket(size_t receive_buffer_size);

bool daemon_support_parse_uevent(const void *message,
                                 size_t message_length,
                                 struct daemon_support_uevent *uevent);
bool daemon_support_uevent_requires_rescan(
    const struct daemon_support_uevent *uevent);

int daemon_support_drain_uevents(int fd,
                                 bool *saw_relevant,
                                 struct daemon_support_uevent *last_relevant,
                                 size_t *drained_messages);

#endif
