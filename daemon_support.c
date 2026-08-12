#define _POSIX_C_SOURCE 200809L

#include "daemon_support.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <systemd/sd-daemon.h>

#define DAEMON_SUPPORT_DEFAULT_RCVBUF (256U * 1024U)
#define DAEMON_SUPPORT_UEVENT_BUFFER_SIZE 8192U

static int daemon_support_sd_result(int result)
{
    if (result < 0) {
        errno = -result;
        return -1;
    }

    return 0;
}

static bool daemon_support_copy(char *destination,
                                size_t destination_size,
                                const char *source,
                                size_t source_length)
{
    if (destination == NULL || destination_size == 0 ||
        source_length >= destination_size) {
        errno = ENAMETOOLONG;
        return false;
    }

    memcpy(destination, source, source_length);
    destination[source_length] = '\0';
    return true;
}

static int daemon_support_store_field(const char *field,
                                      size_t field_length,
                                      const char *prefix,
                                      char *destination,
                                      size_t destination_size)
{
    size_t prefix_length = strlen(prefix);

    if (field_length < prefix_length ||
        memcmp(field, prefix, prefix_length) != 0) {
        return 0;
    }

    if (!daemon_support_copy(destination,
                             destination_size,
                             field + prefix_length,
                             field_length - prefix_length)) {
        return -1;
    }

    return 1;
}

static bool daemon_support_valid_status(const char *status, bool required)
{
    const char *cursor;

    if (status == NULL) {
        return !required;
    }

    for (cursor = status; *cursor != '\0'; ++cursor) {
        if (*cursor == '\n' || *cursor == '\r') {
            return false;
        }
    }

    return true;
}

static int daemon_support_notify_state(const char *state,
                                       const char *status)
{
    int result;

    if (!daemon_support_valid_status(status, false)) {
        errno = EINVAL;
        return -1;
    }

    if (status != NULL && status[0] != '\0') {
        result = sd_notifyf(0, "%s\nSTATUS=%s", state, status);
    } else {
        result = sd_notify(0, state);
    }

    return daemon_support_sd_result(result);
}

static int daemon_support_monotonic_now(uint64_t *now_usec)
{
    struct timespec now;

    if (now_usec == NULL) {
        errno = EINVAL;
        return -1;
    }

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }

    *now_usec = (uint64_t)now.tv_sec * UINT64_C(1000000) +
                (uint64_t)now.tv_nsec / UINT64_C(1000);
    return 0;
}

static bool daemon_support_rescan_action(const char *action)
{
    static const char *const actions[] = {
        "add",
        "remove",
        "change",
        "move",
        "bind",
        "unbind",
        "online",
        "offline"
    };
    size_t index;

    for (index = 0; index < sizeof(actions) / sizeof(actions[0]); ++index) {
        if (strcmp(action, actions[index]) == 0) {
            return true;
        }
    }

    return false;
}

static bool daemon_support_has_prefix(const char *value,
                                      const char *prefix)
{
    size_t prefix_length = strlen(prefix);

    return strncmp(value, prefix, prefix_length) == 0;
}

static enum daemon_support_uevent_kind daemon_support_classify_uevent(
    const struct daemon_support_uevent *uevent)
{
    if (uevent == NULL || !daemon_support_rescan_action(uevent->action)) {
        return DAEMON_SUPPORT_UEVENT_NONE;
    }

    if (strcmp(uevent->subsystem, "block") == 0) {
        if (strcmp(uevent->devtype, "disk") != 0) {
            return DAEMON_SUPPORT_UEVENT_NONE;
        }

        if (uevent->devname[0] != '\0') {
            if (!daemon_support_has_prefix(uevent->devname, "sd")) {
                return DAEMON_SUPPORT_UEVENT_NONE;
            }
        } else if (strstr(uevent->devpath, "/block/sd") == NULL) {
            return DAEMON_SUPPORT_UEVENT_NONE;
        }

        return DAEMON_SUPPORT_UEVENT_BLOCK;
    }

    if (strcmp(uevent->subsystem, "scsi") == 0) {
        if (strcmp(uevent->devtype, "scsi_device") == 0 ||
            strcmp(uevent->devtype, "scsi_target") == 0) {
            return DAEMON_SUPPORT_UEVENT_SCSI;
        }

        return DAEMON_SUPPORT_UEVENT_NONE;
    }

    if (strcmp(uevent->subsystem, "scsi_disk") == 0) {
        return DAEMON_SUPPORT_UEVENT_SCSI;
    }

    if (strcmp(uevent->subsystem, "enclosure") == 0) {
        return DAEMON_SUPPORT_UEVENT_ENCLOSURE;
    }

    if (strcmp(uevent->subsystem, "sas_device") == 0 ||
        strcmp(uevent->subsystem, "sas_end_device") == 0 ||
        strcmp(uevent->subsystem, "sas_expander") == 0 ||
        strcmp(uevent->subsystem, "sas_phy") == 0 ||
        strcmp(uevent->subsystem, "sas_port") == 0) {
        return DAEMON_SUPPORT_UEVENT_SAS_TOPOLOGY;
    }

    return DAEMON_SUPPORT_UEVENT_NONE;
}

int daemon_support_lock_instance(const char *lock_path)
{
    int fd;

    if (lock_path == NULL || lock_path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -1;
    }

    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int saved_errno = errno;

        close(fd);
        errno = saved_errno;
        return -1;
    }

    return fd;
}

int daemon_support_notify_ready(const char *status)
{
    return daemon_support_notify_state("READY=1", status);
}

int daemon_support_notify_status(const char *status)
{
    int result;

    if (!daemon_support_valid_status(status, true)) {
        errno = EINVAL;
        return -1;
    }

    result = sd_notifyf(0, "STATUS=%s", status);
    return daemon_support_sd_result(result);
}

int daemon_support_notify_stopping(const char *status)
{
    return daemon_support_notify_state("STOPPING=1", status);
}

int daemon_support_watchdog_init(struct daemon_support_watchdog *watchdog)
{
    uint64_t interval_usec = 0;
    uint64_t now_usec = 0;
    int result;

    if (watchdog == NULL) {
        errno = EINVAL;
        return -1;
    }

    memset(watchdog, 0, sizeof(*watchdog));

    result = sd_watchdog_enabled(0, &interval_usec);
    if (result < 0) {
        errno = -result;
        return -1;
    }

    if (result == 0) {
        return 0;
    }

    if (daemon_support_monotonic_now(&now_usec) != 0) {
        return -1;
    }

    watchdog->enabled = true;
    watchdog->interval_usec = interval_usec;
    watchdog->ping_interval_usec = interval_usec / 2U;
    if (watchdog->ping_interval_usec == 0) {
        watchdog->ping_interval_usec = 1;
    }

    watchdog->next_ping_deadline_usec =
        now_usec + watchdog->ping_interval_usec;
    return 0;
}

bool daemon_support_watchdog_is_enabled(
    const struct daemon_support_watchdog *watchdog)
{
    return watchdog != NULL && watchdog->enabled;
}

uint64_t daemon_support_watchdog_interval_usec(
    const struct daemon_support_watchdog *watchdog)
{
    if (watchdog == NULL) {
        return 0;
    }

    return watchdog->interval_usec;
}

int daemon_support_watchdog_maybe_ping(
    struct daemon_support_watchdog *watchdog)
{
    uint64_t now_usec = 0;
    int result;

    if (watchdog == NULL) {
        errno = EINVAL;
        return -1;
    }

    if (!watchdog->enabled) {
        return 0;
    }

    if (daemon_support_monotonic_now(&now_usec) != 0) {
        return -1;
    }

    if (now_usec < watchdog->next_ping_deadline_usec) {
        return 0;
    }

    result = sd_notify(0, "WATCHDOG=1");
    if (daemon_support_sd_result(result) != 0) {
        return -1;
    }

    watchdog->next_ping_deadline_usec =
        now_usec + watchdog->ping_interval_usec;
    return 1;
}

int daemon_support_open_uevent_socket(size_t receive_buffer_size)
{
    struct sockaddr_nl address;
    int fd;
    int receive_buffer;

    if (receive_buffer_size == 0) {
        receive_buffer_size = DAEMON_SUPPORT_DEFAULT_RCVBUF;
    }

    if (receive_buffer_size > (size_t)INT_MAX) {
        errno = EINVAL;
        return -1;
    }

    receive_buffer = (int)receive_buffer_size;

    fd = socket(AF_NETLINK,
                SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
                NETLINK_KOBJECT_UEVENT);
    if (fd < 0) {
        return -1;
    }

    if (setsockopt(fd,
                   SOL_SOCKET,
                   SO_RCVBUF,
                   &receive_buffer,
                   sizeof(receive_buffer)) != 0) {
        int saved_errno = errno;

        close(fd);
        errno = saved_errno;
        return -1;
    }

    memset(&address, 0, sizeof(address));
    address.nl_family = AF_NETLINK;
    address.nl_pid = 0;
    address.nl_groups = 1U;

    if (bind(fd, (const struct sockaddr *)&address, sizeof(address)) != 0) {
        int saved_errno = errno;

        close(fd);
        errno = saved_errno;
        return -1;
    }

    return fd;
}

bool daemon_support_parse_uevent(const void *message,
                                 size_t message_length,
                                 struct daemon_support_uevent *uevent)
{
    const char *bytes = message;
    bool saw_header = false;
    size_t offset = 0;

    if (message == NULL || uevent == NULL || message_length == 0) {
        errno = EINVAL;
        return false;
    }

    memset(uevent, 0, sizeof(*uevent));

    while (offset < message_length) {
        const char *field = bytes + offset;
        const void *terminator = memchr(field, '\0', message_length - offset);
        size_t field_length;

        if (terminator == NULL) {
            errno = EINVAL;
            memset(uevent, 0, sizeof(*uevent));
            return false;
        }

        field_length = (size_t)((const char *)terminator - field);
        offset += field_length + 1U;

        if (field_length == 0) {
            continue;
        }

        if (!saw_header) {
            const void *separator = memchr(field, '@', field_length);
            size_t action_length;
            size_t path_length;

            if (separator == NULL || separator == field ||
                separator == field + field_length - 1U) {
                errno = EINVAL;
                memset(uevent, 0, sizeof(*uevent));
                return false;
            }

            action_length = (size_t)((const char *)separator - field);
            path_length = field_length - action_length - 1U;

            if (!daemon_support_copy(uevent->action,
                                     sizeof(uevent->action),
                                     field,
                                     action_length) ||
                !daemon_support_copy(uevent->devpath,
                                     sizeof(uevent->devpath),
                                     (const char *)separator + 1U,
                                     path_length)) {
                memset(uevent, 0, sizeof(*uevent));
                return false;
            }

            saw_header = true;
            continue;
        }

        {
            const struct {
                const char *prefix;
                char *destination;
                size_t destination_size;
            } fields[] = {
                {"ACTION=", uevent->action, sizeof(uevent->action)},
                {"DEVPATH=", uevent->devpath, sizeof(uevent->devpath)},
                {"SUBSYSTEM=", uevent->subsystem, sizeof(uevent->subsystem)},
                {"DEVTYPE=", uevent->devtype, sizeof(uevent->devtype)},
                {"DEVNAME=", uevent->devname, sizeof(uevent->devname)},
                {"SEQNUM=", uevent->seqnum, sizeof(uevent->seqnum)}
            };
            size_t index;

            for (index = 0; index < sizeof(fields) / sizeof(fields[0]);
                 ++index) {
                int matched = daemon_support_store_field(field,
                                                         field_length,
                                                         fields[index].prefix,
                                                         fields[index]
                                                             .destination,
                                                         fields[index]
                                                             .destination_size);

                if (matched < 0) {
                    memset(uevent, 0, sizeof(*uevent));
                    return false;
                }

                if (matched > 0) {
                    break;
                }
            }
        }
    }

    if (!saw_header || uevent->action[0] == '\0' || uevent->devpath[0] == '\0') {
        errno = EINVAL;
        memset(uevent, 0, sizeof(*uevent));
        return false;
    }

    uevent->kind = daemon_support_classify_uevent(uevent);
    return true;
}

bool daemon_support_uevent_requires_rescan(
    const struct daemon_support_uevent *uevent)
{
    return uevent != NULL && uevent->kind != DAEMON_SUPPORT_UEVENT_NONE;
}

int daemon_support_drain_uevents(int fd,
                                 bool *saw_relevant,
                                 struct daemon_support_uevent *last_relevant,
                                 size_t *drained_messages)
{
    unsigned char buffer[DAEMON_SUPPORT_UEVENT_BUFFER_SIZE];
    bool relevant = false;
    size_t drained = 0;

    if (fd < 0) {
        errno = EINVAL;
        return -1;
    }

    if (saw_relevant != NULL) {
        *saw_relevant = false;
    }

    if (last_relevant != NULL) {
        memset(last_relevant, 0, sizeof(*last_relevant));
    }

    if (drained_messages != NULL) {
        *drained_messages = 0;
    }

    for (;;) {
        struct sockaddr_nl address;
        struct iovec iov;
        struct msghdr message;
        ssize_t received;

        memset(&address, 0, sizeof(address));
        memset(&message, 0, sizeof(message));

        iov.iov_base = buffer;
        iov.iov_len = sizeof(buffer);

        message.msg_name = &address;
        message.msg_namelen = sizeof(address);
        message.msg_iov = &iov;
        message.msg_iovlen = 1;

        received = recvmsg(fd, &message, MSG_DONTWAIT);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }

            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }

            if (errno == ENOBUFS) {
                relevant = true;
                continue;
            }

            return -1;
        }

        drained++;

        if ((message.msg_flags & MSG_TRUNC) != 0) {
            relevant = true;
            continue;
        }

        if (message.msg_namelen >= sizeof(address) &&
            address.nl_family == AF_NETLINK &&
            address.nl_pid != 0) {
            continue;
        }

        {
            struct daemon_support_uevent uevent;

            if (!daemon_support_parse_uevent(buffer,
                                             (size_t)received,
                                             &uevent)) {
                continue;
            }

            if (!daemon_support_uevent_requires_rescan(&uevent)) {
                continue;
            }

            relevant = true;
            if (last_relevant != NULL) {
                *last_relevant = uevent;
            }
        }
    }

    if (saw_relevant != NULL) {
        *saw_relevant = relevant;
    }

    if (drained_messages != NULL) {
        *drained_messages = drained;
    }

    return 0;
}
