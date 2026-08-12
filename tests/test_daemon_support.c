#define _POSIX_C_SOURCE 200809L

#include "../daemon_support.h"

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define ARRAY_LEN(value) (sizeof(value) / sizeof((value)[0]))
#define MESSAGE_LEN(value) (sizeof(value) - 1U)

static void fail_test(const char *message,
                      const char *file,
                      int line)
{
    fprintf(stderr, "%s:%d: %s\n", file, line, message);
    exit(EXIT_FAILURE);
}

#define EXPECT_TRUE(condition)                                                 \
    do {                                                                       \
        if (!(condition)) {                                                    \
            fail_test("expected true: " #condition, __FILE__, __LINE__);       \
        }                                                                      \
    } while (0)

#define EXPECT_FALSE(condition)                                                \
    do {                                                                       \
        if (condition) {                                                       \
            fail_test("expected false: " #condition, __FILE__, __LINE__);      \
        }                                                                      \
    } while (0)

#define EXPECT_EQ_INT(expected, actual)                                        \
    do {                                                                       \
        int expected_value = (expected);                                       \
        int actual_value = (actual);                                           \
        if (expected_value != actual_value) {                                  \
            fprintf(stderr,                                                    \
                    "%s:%d: expected %d, got %d\n",                            \
                    __FILE__,                                                  \
                    __LINE__,                                                  \
                    expected_value,                                            \
                    actual_value);                                             \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

static void expect_rescan(const char *message,
                          size_t message_length,
                          enum daemon_support_uevent_kind expected_kind)
{
    struct daemon_support_uevent uevent;

    EXPECT_TRUE(daemon_support_parse_uevent(message, message_length, &uevent));
    EXPECT_EQ_INT((int)expected_kind, (int)uevent.kind);
    EXPECT_EQ_INT(expected_kind != DAEMON_SUPPORT_UEVENT_NONE,
                  daemon_support_uevent_requires_rescan(&uevent));
}

static void test_block_disk_event(void)
{
    static const char message[] =
        "add@/devices/pci0000:00/0000:00:17.0/host6/target6:0:11/6:0:11:0/"
        "block/sda\0"
        "ACTION=add\0"
        "DEVPATH=/devices/pci0000:00/0000:00:17.0/host6/target6:0:11/"
        "6:0:11:0/block/sda\0"
        "SUBSYSTEM=block\0"
        "DEVTYPE=disk\0"
        "DEVNAME=sda\0"
        "SEQNUM=1001\0";

    expect_rescan(message, MESSAGE_LEN(message), DAEMON_SUPPORT_UEVENT_BLOCK);
}

static void test_block_partition_ignored(void)
{
    static const char message[] =
        "change@/devices/pci0000:00/0000:00:17.0/host6/target6:0:11/6:0:11:0/"
        "block/sda/sda1\0"
        "ACTION=change\0"
        "DEVPATH=/devices/pci0000:00/0000:00:17.0/host6/target6:0:11/"
        "6:0:11:0/block/sda/sda1\0"
        "SUBSYSTEM=block\0"
        "DEVTYPE=partition\0"
        "DEVNAME=sda1\0"
        "SEQNUM=1002\0";

    expect_rescan(message, MESSAGE_LEN(message), DAEMON_SUPPORT_UEVENT_NONE);
}

static void test_scsi_device_event(void)
{
    static const char message[] =
        "add@/devices/pci0000:00/0000:00:17.0/host6/port-6:0/"
        "end_device-6:0/target6:0:11/6:0:11:0\0"
        "ACTION=add\0"
        "DEVPATH=/devices/pci0000:00/0000:00:17.0/host6/port-6:0/"
        "end_device-6:0/target6:0:11/6:0:11:0\0"
        "SUBSYSTEM=scsi\0"
        "DEVTYPE=scsi_device\0"
        "SEQNUM=1003\0";

    expect_rescan(message, MESSAGE_LEN(message), DAEMON_SUPPORT_UEVENT_SCSI);
}

static void test_scsi_host_ignored(void)
{
    static const char message[] =
        "add@/devices/pci0000:00/0000:00:17.0/host6\0"
        "ACTION=add\0"
        "DEVPATH=/devices/pci0000:00/0000:00:17.0/host6\0"
        "SUBSYSTEM=scsi\0"
        "DEVTYPE=scsi_host\0"
        "SEQNUM=1004\0";

    expect_rescan(message, MESSAGE_LEN(message), DAEMON_SUPPORT_UEVENT_NONE);
}

static void test_enclosure_event(void)
{
    static const char message[] =
        "change@/class/enclosure/6:0:11:0/SLOT 00\0"
        "ACTION=change\0"
        "DEVPATH=/class/enclosure/6:0:11:0/SLOT 00\0"
        "SUBSYSTEM=enclosure\0"
        "SEQNUM=1005\0";

    expect_rescan(message,
                  MESSAGE_LEN(message),
                  DAEMON_SUPPORT_UEVENT_ENCLOSURE);
}

static void test_sas_topology_event(void)
{
    static const char message[] =
        "add@/devices/pci0000:00/0000:00:17.0/host6/port-6:0/"
        "end_device-6:0/sas_end_device/end_device-6:0\0"
        "ACTION=add\0"
        "DEVPATH=/devices/pci0000:00/0000:00:17.0/host6/port-6:0/"
        "end_device-6:0/sas_end_device/end_device-6:0\0"
        "SUBSYSTEM=sas_end_device\0"
        "SEQNUM=1006\0";

    expect_rescan(message,
                  MESSAGE_LEN(message),
                  DAEMON_SUPPORT_UEVENT_SAS_TOPOLOGY);
}

static void test_sas_host_ignored(void)
{
    static const char message[] =
        "change@/devices/pci0000:00/0000:00:17.0/host6\0"
        "ACTION=change\0"
        "DEVPATH=/devices/pci0000:00/0000:00:17.0/host6\0"
        "SUBSYSTEM=sas_host\0"
        "SEQNUM=1007\0";

    expect_rescan(message, MESSAGE_LEN(message), DAEMON_SUPPORT_UEVENT_NONE);
}

static void test_invalid_message_rejected(void)
{
    static const char invalid_message[] = {'a', 'd', 'd', '@', '/', 'b', 'a'};
    struct daemon_support_uevent uevent;

    errno = 0;
    EXPECT_FALSE(daemon_support_parse_uevent(invalid_message,
                                             ARRAY_LEN(invalid_message),
                                             &uevent));
    EXPECT_EQ_INT(EINVAL, errno);
}

static void test_lock_contention(void)
{
    const char *lock_path = "daemon_support.h";
    int lock_fd = daemon_support_lock_instance(lock_path);
    pid_t child;
    int status = 0;
    int second_fd;

    EXPECT_TRUE(lock_fd >= 0);

    child = fork();
    EXPECT_TRUE(child >= 0);

    if (child == 0) {
        int child_fd;

        close(lock_fd);
        errno = 0;
        child_fd = daemon_support_lock_instance(lock_path);
        if (child_fd >= 0) {
            close(child_fd);
            _exit(EXIT_FAILURE);
        }

        if (errno != EWOULDBLOCK && errno != EAGAIN) {
            _exit(EXIT_FAILURE);
        }

        _exit(EXIT_SUCCESS);
    }

    EXPECT_TRUE(waitpid(child, &status, 0) == child);
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ_INT(EXIT_SUCCESS, WEXITSTATUS(status));

    EXPECT_EQ_INT(0, close(lock_fd));

    second_fd = daemon_support_lock_instance(lock_path);
    EXPECT_TRUE(second_fd >= 0);
    EXPECT_EQ_INT(0, close(second_fd));
}

int main(void)
{
    test_block_disk_event();
    test_block_partition_ignored();
    test_scsi_device_event();
    test_scsi_host_ignored();
    test_enclosure_event();
    test_sas_topology_event();
    test_sas_host_ignored();
    test_invalid_message_rejected();
    test_lock_contention();
    return EXIT_SUCCESS;
}
