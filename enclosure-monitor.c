#define _GNU_SOURCE

#include "drive_parser.h"
#include "daemon_support.h"
#include "alert_logic.h"
#include "ses_parser.h"

#include <stddef.h>
#include <atasmart.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <libzfs.h>
#include <poll.h>
#include <scsi/sg.h>
#include <signal.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <syslog.h>
#include <sys/ioctl.h>
#include <systemd/sd-journal.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define MAX_SLOTS 128
#define FIELD_LEN 128
#define CARD_WIDTH 20
#define HISTORY_DIR "/var/lib/enclosure-monitor"
#define HISTORY_FILE HISTORY_DIR "/history.csv"
#define HBA_HISTORY_FILE HISTORY_DIR "/hba-history.csv"
#define SELFTEST_STATE_FILE HISTORY_DIR "/selftest-state.tsv"
#define DAEMON_LOCK_FILE HISTORY_DIR "/daemon.lock"
#define DAEMON_STATE_FILE HISTORY_DIR "/daemon-state.tsv"
#define HISTORY_INTERVAL 300
#define HISTORY_RETENTION (90 * 24 * 60 * 60)
#define MAX_ALERTS (MAX_SLOTS * 2 * 16 + 32)
#define MAIL_BODY_SIZE 65536
#define DEFAULT_MAIL_TIMEOUT 30

#ifndef ENCLOSURE_MONITOR_VERSION
#define ENCLOSURE_MONITOR_VERSION "development"
#endif

enum severity {
    SEV_EMPTY,
    SEV_OK,
    SEV_WARN,
    SEV_CRIT,
    SEV_UNKNOWN
};

struct slot {
    int ses_slot;
    char device[NAME_MAX + 1];
    char enclosure_status[FIELD_LEN];
    char model[FIELD_LEN];
    char serial[FIELD_LEN];
    char wwn[FIELD_LEN];
    char interface[FIELD_LEN];
    char firmware[FIELD_LEN];
    char self_test_history[FIELD_LEN];
    char form_factor[FIELD_LEN];
    char provisioning[FIELD_LEN];
    char capacity[FIELD_LEN];
    char smart_health[FIELD_LEN];
    char smart_test[FIELD_LEN];
    char zfs_pool[FIELD_LEN];
    char zfs_vdev[FIELD_LEN];
    char zfs_state[FIELD_LEN];
    long zfs_read;
    long zfs_write;
    long zfs_checksum;
    int locate;
    int power_status;
    long reallocated;
    long pending;
    long uncorrectable;
    long temperature;
    long power_on_hours;
    long power_cycles;
    long crc_errors;
    long sas_read_uncorrected;
    long sas_write_uncorrected;
    long sas_verify_uncorrected;
    long sas_non_medium_errors;
    long sas_grown_defects;
    long logical_block_size;
    long physical_block_size;
    long rotational;
    long rpm;
    long load_cycles;
    uint64_t blocks_read;
    uint64_t blocks_written;
    uint64_t read_commands;
    uint64_t write_commands;
    long temperature_trip;
    long sas_link_rate_mbps;
    long sas_invalid_dwords;
    long sas_disparity_errors;
    long sas_loss_sync;
    long sas_phy_resets;
    struct em_sas_port_result sas_ports;
    bool sas_background_scan_present;
    bool sas_background_scan_active;
    unsigned sas_background_scan_status;
    unsigned sas_background_scan_progress_raw;
    long sas_background_scans;
    long sas_background_medium_scans;
    long sas_power_active_transitions;
    long sas_power_idle_a_transitions;
    long sas_power_idle_b_transitions;
    long sas_power_idle_c_transitions;
    long sas_power_standby_z_transitions;
    long sas_power_standby_y_transitions;
    bool firmware_mismatch;
    enum severity severity;
};

struct thresholds {
    long warn_reallocated;
    long crit_pending;
    long warn_uncorrectable;
    long warn_temperature;
    long crit_temperature;
};

struct notification_config {
    long daemon_interval;
    long reminder_interval;
    long mail_timeout;
    long expected_hba_pcie_width;
    long short_test_interval_days;
    long long_test_interval_days;
    long self_test_hour;
    bool notify_warning;
    bool notify_critical;
    bool notify_unknown;
    bool notify_firmware_mismatch;
    bool notify_enclosure_fault;
    bool notify_hba_fault;
    bool notify_self_test;
    char mail_to[1024];
    char sendmail_path[PATH_MAX];
    char state_file[PATH_MAX];
};

struct alert {
    char id[256];
    char source[256];
    enum severity severity;
    bool enabled;
    uint64_t fingerprint;
    char summary[256];
    char detail[1024];
};

struct alert_state {
    char id[256];
    char source[256];
    enum severity severity;
    time_t last_sent;
    uint64_t fingerprint;
    char summary[256];
    char detail[1024];
};

struct sas_module_info {
    char name[FIELD_LEN];
    char sysfs_name[FIELD_LEN];
    char vendor[FIELD_LEN];
    char product[FIELD_LEN];
    char revision[FIELD_LEN];
    char status[SES_PARSER_STATUS_NAME_LEN];
    unsigned phy_count;
    uint64_t sas_address;
    bool additional_status_valid;
    bool active_path;
};

struct enclosure_info {
    char vendor[FIELD_LEN];
    char product[FIELD_LEN];
    char firmware[FIELD_LEN];
    char serial[FIELD_LEN];
    char hba_model[FIELD_LEN];
    char hba_firmware[FIELD_LEN];
    char hba_bios[FIELD_LEN];
    char hba_chip[FIELD_LEN];
    char hba_driver[FIELD_LEN];
    char hba_driver_version[FIELD_LEN];
    char hba_mode[FIELD_LEN];
    char hba_sas_address[FIELD_LEN];
    char hba_pci_address[FIELD_LEN];
    char hba_pci_id[FIELD_LEN];
    char hba_pci_subsystem_id[FIELD_LEN];
    char hba_physical_slot[FIELD_LEN];
    char hba_pcie_current_speed[FIELD_LEN];
    char hba_pcie_max_speed[FIELD_LEN];
    long hba_pcie_current_width;
    long hba_pcie_max_width;
    long hba_queue_depth;
    long hba_max_queue_depth;
    long hba_reply_queues;
    long hba_resets;
    long hba_host_busy;
    long hba_recovery;
    long hba_aer_correctable;
    long hba_aer_nonfatal;
    long hba_aer_fatal;
    struct ses_parser_result ses;
    size_t sas_module_count;
    struct sas_module_info
        sas_modules[SES_PARSER_MAX_EXPANDER_ELEMENTS];
    int psu_total;
    int psu_ok;
    int fan_total;
    int fan_ok;
    int fan_min_rpm;
    int fan_max_rpm;
    int temperature_total;
    int temperature_ok;
    int temperature_max;
    int voltage_total;
    int voltage_ok;
    int voltage_min_centivolts;
    int voltage_max_centivolts;
    int current_total;
    int current_ok;
    int current_min_centiamps;
    int current_max_centiamps;
    int fault_count;
};

static struct thresholds limits;
static struct notification_config notifications;

static volatile sig_atomic_t stop_requested;
static volatile sig_atomic_t resize_requested;
static volatile sig_atomic_t reload_requested;
static struct termios original_termios;
static bool termios_changed;
static bool use_color;
static char runtime_warning[256];
static char detail_events[8192];
static bool show_drive_details;
static bool show_detail_events;
static bool show_alerts;
static bool show_replacement_workflow;
static bool filter_problems;
static int sort_mode;
static bool show_hardware_panel;
static struct enclosure_info enclosure_health;
static time_t last_history_sample;

static bool start_smart_test(const struct slot *slot);
static bool run_smart_test(const struct slot *slot, bool extended);
static bool load_config(const char *path, bool required);
static bool validate_daemon_config(const char *path);

static void reset_config_defaults(void)
{
    limits = (struct thresholds) {
        .warn_reallocated = 1,
        .crit_pending = 1,
        .warn_uncorrectable = 1,
        .warn_temperature = 45,
        .crit_temperature = 55
    };
    notifications = (struct notification_config) {
        .daemon_interval = 300,
        .reminder_interval = 86400,
        .mail_timeout = DEFAULT_MAIL_TIMEOUT,
        .expected_hba_pcie_width = 0,
        .short_test_interval_days = 0,
        .long_test_interval_days = 0,
        .self_test_hour = 2,
        .notify_warning = true,
        .notify_critical = true,
        .notify_unknown = false,
        .notify_firmware_mismatch = true,
        .notify_enclosure_fault = true,
        .notify_hba_fault = true,
        .notify_self_test = true,
        .mail_to = "root",
        .sendmail_path = "/usr/local/sbin/m365-sendmail",
        .state_file = DAEMON_STATE_FILE
    };
}

static void handle_signal(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

static void handle_resize(int signal_number)
{
    (void)signal_number;
    resize_requested = 1;
}

static void handle_reload(int signal_number)
{
    (void)signal_number;
    reload_requested = 1;
}

static bool install_signal_handler(int signal_number,
                                   void (*handler)(int))
{
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    sigemptyset(&action.sa_mask);
    return sigaction(signal_number, &action, NULL) == 0;
}

static void restore_terminal(void)
{
    if (termios_changed)
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &original_termios);
    if (use_color)
        printf("\033[0m\033[?25h");
}

static void trim(char *value)
{
    char *start = value;
    char *end;

    while (isspace((unsigned char)*start))
        start++;
    if (start != value)
        memmove(value, start, strlen(start) + 1);

    end = value + strlen(value);
    while (end > value && isspace((unsigned char)end[-1]))
        end--;
    *end = '\0';
}

static bool read_text_file(const char *path, char *buffer, size_t size)
{
    FILE *file = fopen(path, "r");

    if (!file)
        return false;
    if (!fgets(buffer, (int)size, file)) {
        fclose(file);
        return false;
    }
    fclose(file);
    trim(buffer);
    return true;
}

static bool is_number(const char *value)
{
    if (!*value)
        return false;
    for (; *value; value++) {
        if (!isdigit((unsigned char)*value))
            return false;
    }
    return true;
}

static bool build_path(char *output, size_t size, const char *base,
                       const char *component, const char *suffix)
{
    size_t base_length = strlen(base);
    size_t component_length = strlen(component);
    size_t suffix_length = strlen(suffix);
    size_t needed = base_length + 1 + component_length + suffix_length + 1;

    if (needed > size)
        return false;
    memcpy(output, base, base_length);
    output[base_length] = '/';
    memcpy(output + base_length + 1, component, component_length);
    memcpy(output + base_length + 1 + component_length, suffix,
           suffix_length + 1);
    return true;
}

static bool append_path(char *output, size_t size, const char *base,
                        const char *suffix)
{
    size_t base_length = strlen(base);
    size_t suffix_length = strlen(suffix);

    if (base_length + suffix_length + 1 > size)
        return false;
    memcpy(output, base, base_length);
    memcpy(output + base_length, suffix, suffix_length + 1);
    return true;
}

static int count_slots(const char *enclosure_path)
{
    DIR *directory = opendir(enclosure_path);
    struct dirent *entry;
    int count = 0;

    if (!directory)
        return -1;
    while ((entry = readdir(directory)) != NULL) {
        if (is_number(entry->d_name))
            count++;
    }
    closedir(directory);
    return count;
}

static int count_attached_devices(const char *enclosure_path)
{
    DIR *directory = opendir(enclosure_path);
    struct dirent *entry;
    int count = 0;

    if (!directory)
        return -1;
    while ((entry = readdir(directory)) != NULL) {
        char block_path[PATH_MAX + NAME_MAX + 32];
        DIR *block_directory;

        if (!is_number(entry->d_name))
            continue;
        if (!build_path(block_path, sizeof(block_path), enclosure_path,
                        entry->d_name, "/device/block"))
            continue;
        block_directory = opendir(block_path);
        if (!block_directory)
            continue;
        while ((entry = readdir(block_directory)) != NULL) {
            if (entry->d_name[0] != '.') {
                count++;
                break;
            }
        }
        closedir(block_directory);
    }
    closedir(directory);
    return count;
}

static bool find_enclosure(char *path, size_t size)
{
    const char *root = "/sys/class/enclosure";
    DIR *directory = opendir(root);
    struct dirent *entry;
    int best_count = 0;
    int best_attached = -1;

    if (!directory)
        return false;
    while ((entry = readdir(directory)) != NULL) {
        char candidate[512];
        int count;
        int attached;

        if (entry->d_name[0] == '.')
            continue;
        if (!build_path(candidate, sizeof(candidate), root, entry->d_name, ""))
            continue;
        count = count_slots(candidate);
        attached = count_attached_devices(candidate);
        if (attached > best_attached ||
            (attached == best_attached && count > best_count)) {
            best_attached = attached;
            best_count = count;
            if (strlen(candidate) >= size)
                continue;
            memcpy(path, candidate, strlen(candidate) + 1);
        }
    }
    closedir(directory);
    return best_count > 0;
}

static int discover_populated_enclosures(char paths[][PATH_MAX], int maximum)
{
    const char *root = "/sys/class/enclosure";
    DIR *directory = opendir(root);
    struct dirent *entry;
    int count = 0;

    if (!directory)
        return 0;
    while ((entry = readdir(directory)) != NULL && count < maximum) {
        char candidate[PATH_MAX];

        if (entry->d_name[0] == '.')
            continue;
        if (!build_path(candidate, sizeof(candidate), root, entry->d_name, ""))
            continue;
        if (count_attached_devices(candidate) <= 0)
            continue;
        snprintf(paths[count], PATH_MAX, "%s", candidate);
        count++;
    }
    closedir(directory);
    return count;
}

static bool find_block_device(const char *slot_path, char *device, size_t size)
{
    char block_path[PATH_MAX + NAME_MAX + 32];
    DIR *directory;
    struct dirent *entry;

    if (!append_path(block_path, sizeof(block_path), slot_path,
                     "/device/block"))
        return false;
    directory = opendir(block_path);
    if (!directory)
        return false;

    while ((entry = readdir(directory)) != NULL) {
        if (entry->d_name[0] == '.')
            continue;
        if (strlen(entry->d_name) >= size)
            continue;
        memcpy(device, entry->d_name, strlen(entry->d_name) + 1);
        closedir(directory);
        return true;
    }
    closedir(directory);
    return false;
}

static void read_sysfs_identity(struct slot *slot)
{
    char path[PATH_MAX];
    char value[FIELD_LEN];
    const char *wwn;

    snprintf(path, sizeof(path), "/sys/class/block/%.200s/device/model",
             slot->device);
    if (!slot->model[0] && read_text_file(path, value, sizeof(value)))
        snprintf(slot->model, sizeof(slot->model), "%s", value);
    snprintf(path, sizeof(path), "/sys/class/block/%.200s/device/wwid",
             slot->device);
    if (read_text_file(path, value, sizeof(value))) {
        wwn = strrchr(value, '.');
        wwn = wwn ? wwn + 1 : value;
        if (!slot->wwn[0])
            snprintf(slot->wwn, sizeof(slot->wwn), "%s", wwn);
        if (!slot->serial[0])
            snprintf(slot->serial, sizeof(slot->serial), "%s", wwn);
    }
    snprintf(path, sizeof(path), "/sys/class/block/%.200s/size", slot->device);
    if (!slot->capacity[0] && read_text_file(path, value, sizeof(value))) {
        unsigned long long sectors = strtoull(value, NULL, 10);

        snprintf(slot->capacity, sizeof(slot->capacity), "%.2f TB",
                 (double)sectors * 512.0 / 1000000000000.0);
    }
    const struct {
        const char *name;
        long *destination;
    } geometry[] = {
        {"logical_block_size", &slot->logical_block_size},
        {"physical_block_size", &slot->physical_block_size},
        {"rotational", &slot->rotational}
    };
    for (size_t i = 0; i < sizeof(geometry) / sizeof(geometry[0]); i++) {
        snprintf(path, sizeof(path), "/sys/class/block/%.200s/queue/%s",
                 slot->device, geometry[i].name);
        if (read_text_file(path, value, sizeof(value)))
            *geometry[i].destination = strtol(value, NULL, 10);
    }
    snprintf(path, sizeof(path),
             "/sys/class/block/%.200s/queue/discard_max_bytes", slot->device);
    if (read_text_file(path, value, sizeof(value)) &&
        strtoull(value, NULL, 10) > 0)
        snprintf(slot->provisioning, sizeof(slot->provisioning),
                 "discard/thin capable");
    else
        snprintf(slot->provisioning, sizeof(slot->provisioning),
                 "fully provisioned");
    if (slot->rotational == 0 && slot->rpm < 0)
        slot->rpm = 0;
}

static void parse_smart_attribute(SkDisk *disk,
                                  const SkSmartAttributeParsedData *attribute,
                                  void *userdata)
{
    struct slot *slot = userdata;
    uint64_t raw = em_ata_raw_value(attribute->raw);

    (void)disk;
    switch (attribute->id) {
    case 5:
        slot->reallocated = (long)raw;
        break;
    case 9:
        slot->power_on_hours = (long)raw;
        break;
    case 12:
        slot->power_cycles = (long)raw;
        break;
    case 194:
        if (attribute->pretty_unit == SK_SMART_ATTRIBUTE_UNIT_MKELVIN)
            slot->temperature =
                (long)((attribute->pretty_value - 273150) / 1000);
        else
            slot->temperature = (long)(raw & 0xff);
        break;
    case 193:
        slot->load_cycles = (long)raw;
        break;
    case 197:
        slot->pending = (long)raw;
        break;
    case 198:
        slot->uncorrectable = (long)raw;
        break;
    case 199:
        slot->crc_errors = (long)raw;
        break;
    case 241:
        slot->blocks_written = raw;
        break;
    case 242:
        slot->blocks_read = raw;
        break;
    default:
        break;
    }
}

static bool scsi_execute(int descriptor, unsigned char *command,
                         unsigned command_length, void *data,
                         unsigned data_length, int direction)
{
    unsigned char sense[64] = {0};
    sg_io_hdr_t request;

    memset(&request, 0, sizeof(request));
    request.interface_id = 'S';
    request.dxfer_direction = direction;
    request.cmd_len = command_length;
    request.mx_sb_len = sizeof(sense);
    request.dxfer_len = data_length;
    request.dxferp = data;
    request.cmdp = command;
    request.sbp = sense;
    request.timeout = 10000;
    if (ioctl(descriptor, SG_IO, &request) != 0)
        return false;
    if ((request.info & SG_INFO_OK_MASK) == SG_INFO_OK)
        return true;

    unsigned sense_format = sense[0] & 0x7f;
    unsigned sense_key = (sense_format == 0x72 || sense_format == 0x73) ?
                             (sense[1] & 0x0f) :
                             (sense[2] & 0x0f);
    return sense_key == 0x01;
}

static bool scsi_log_sense(int descriptor, unsigned page,
                           unsigned char *data, size_t size)
{
    unsigned char command[10] = {
        0x4d, 0x00, (unsigned char)(0x40 | (page & 0x3f)), 0x00, 0x00,
        0x00, 0x00, (unsigned char)(size >> 8), (unsigned char)size, 0x00
    };

    memset(data, 0, size);
    return scsi_execute(descriptor, command, sizeof(command), data,
                        (unsigned)size, SG_DXFER_FROM_DEV) &&
           (data[0] & 0x3f) == page;
}

static bool ses_receive_page(int descriptor, unsigned page,
                             unsigned char *data, size_t size)
{
    unsigned char command[6] = {
        0x1c, 0x01, (unsigned char)page,
        (unsigned char)(size >> 8), (unsigned char)size, 0
    };

    memset(data, 0, size);
    return scsi_execute(descriptor, command, sizeof(command), data,
                        (unsigned)size, SG_DXFER_FROM_DEV) &&
           data[0] == page;
}

static int open_enclosure_generic(const char *enclosure_path)
{
    char generic_path[PATH_MAX];
    char device_path[PATH_MAX];
    DIR *directory;
    struct dirent *entry;
    int descriptor = -1;

    if (!append_path(generic_path, sizeof(generic_path), enclosure_path,
                     "/device/scsi_generic"))
        return -1;
    directory = opendir(generic_path);
    if (!directory)
        return -1;
    while ((entry = readdir(directory)) != NULL) {
        if (entry->d_name[0] == '.')
            continue;
        snprintf(device_path, sizeof(device_path), "/dev/%.240s",
                 entry->d_name);
        descriptor = open(device_path, O_RDONLY | O_NONBLOCK);
        break;
    }
    closedir(directory);
    return descriptor;
}

static void copy_inquiry_field(char *destination, size_t destination_size,
                               const unsigned char *source, size_t length)
{
    if (length >= destination_size)
        length = destination_size - 1;
    memcpy(destination, source, length);
    destination[length] = '\0';
    trim(destination);
}

static void read_optional_text(const char *base, const char *name,
                               char *destination, size_t destination_size)
{
    char path[PATH_MAX];

    if (append_path(path, sizeof(path), base, name))
        read_text_file(path, destination, destination_size);
}

static void copy_bounded_text(char *destination, size_t destination_size,
                              const char *source)
{
    size_t length;

    if (!destination_size)
        return;
    length = strlen(source);
    if (length >= destination_size)
        length = destination_size - 1;
    memcpy(destination, source, length);
    destination[length] = '\0';
}

static void read_optional_long(const char *base, const char *name, long *value)
{
    char text[64] = "";

    read_optional_text(base, name, text, sizeof(text));
    if (text[0]) {
        char *end;
        long parsed;

        errno = 0;
        parsed = strtol(text, &end, 10);
        if (!errno && end != text && !*end)
            *value = parsed;
    }
}

static void read_named_counter(const char *base, const char *name,
                               const char *wanted, long *value)
{
    char path[PATH_MAX];
    FILE *file;
    char line[256];

    if (!append_path(path, sizeof(path), base, name))
        return;
    file = fopen(path, "r");
    if (!file)
        return;
    while (fgets(line, sizeof(line), file)) {
        char label[128];
        long parsed;

        if (sscanf(line, "%127s %ld", label, &parsed) == 2 &&
            !strcmp(label, wanted)) {
            *value = parsed;
            break;
        }
    }
    fclose(file);
}

static void find_pci_physical_slot(const char *pci_address,
                                   char *destination,
                                   size_t destination_size)
{
    DIR *directory = opendir("/sys/bus/pci/slots");
    struct dirent *entry;

    if (!directory)
        return;
    while ((entry = readdir(directory)) != NULL) {
        char base[PATH_MAX];
        char address[FIELD_LEN] = "";

        if (entry->d_name[0] == '.')
            continue;
        snprintf(base, sizeof(base), "/sys/bus/pci/slots/%.200s",
                 entry->d_name);
        read_optional_text(base, "/address", address, sizeof(address));
        if (address[0] && !strncmp(pci_address, address, strlen(address))) {
            copy_bounded_text(destination, destination_size, entry->d_name);
            break;
        }
    }
    closedir(directory);
}

static void read_sas_module_identities(const char *enclosure_path)
{
    struct sas_module_info identities[SES_PARSER_MAX_EXPANDER_ELEMENTS];
    char enclosure_device[PATH_MAX];
    char resolved[PATH_MAX];
    char active_name[FIELD_LEN] = "";
    char host_prefix[FIELD_LEN];
    const char *host;
    const char *active;
    DIR *directory;
    struct dirent *entry;
    size_t identity_count = 0;
    int host_number;

    if (!append_path(enclosure_device, sizeof(enclosure_device),
                     enclosure_path, "/device") ||
        !realpath(enclosure_device, resolved))
        return;
    host = strstr(resolved, "/host");
    if (!host || sscanf(host, "/host%d", &host_number) != 1)
        return;
    snprintf(host_prefix, sizeof(host_prefix), "expander-%d:", host_number);
    active = strstr(resolved, "/expander-");
    if (active) {
        active++;
        size_t length = strcspn(active, "/");

        if (length < sizeof(active_name)) {
            memcpy(active_name, active, length);
            active_name[length] = '\0';
        }
    }

    directory = opendir("/sys/class/sas_expander");
    if (!directory)
        return;
    while ((entry = readdir(directory)) != NULL &&
           identity_count < SES_PARSER_MAX_EXPANDER_ELEMENTS) {
        struct sas_module_info *identity;
        char base[PATH_MAX];

        if (strncmp(entry->d_name, host_prefix, strlen(host_prefix)))
            continue;
        identity = &identities[identity_count++];
        memset(identity, 0, sizeof(*identity));
        copy_bounded_text(identity->sysfs_name,
                          sizeof(identity->sysfs_name), entry->d_name);
        identity->active_path = active_name[0] &&
                                !strcmp(entry->d_name, active_name);
        snprintf(base, sizeof(base), "/sys/class/sas_expander/%.200s",
                 entry->d_name);
        read_optional_text(base, "/vendor_id", identity->vendor,
                           sizeof(identity->vendor));
        read_optional_text(base, "/product_id", identity->product,
                           sizeof(identity->product));
        read_optional_text(base, "/product_rev", identity->revision,
                           sizeof(identity->revision));
    }
    closedir(directory);

    for (size_t i = 1; i < identity_count; i++) {
        struct sas_module_info current = identities[i];
        size_t position = i;

        while (position > 0 &&
               strcmp(identities[position - 1].sysfs_name,
                      current.sysfs_name) > 0) {
            identities[position] = identities[position - 1];
            position--;
        }
        identities[position] = current;
    }

    enclosure_health.sas_module_count =
        enclosure_health.ses.expander_element_count;
    for (size_t i = 0; i < enclosure_health.sas_module_count; i++) {
        const struct ses_parser_expander_element *source =
            &enclosure_health.ses.expander_elements[i];
        struct sas_module_info *module =
            &enclosure_health.sas_modules[i];

        copy_bounded_text(module->name, sizeof(module->name), source->name);
        copy_bounded_text(module->status, sizeof(module->status),
                          source->status_name);
        module->phy_count = source->phy_count;
        module->sas_address = source->sas_address;
        module->additional_status_valid =
            source->additional_status_valid;
    }

    bool identity_used[SES_PARSER_MAX_EXPANDER_ELEMENTS] = {false};
    for (size_t i = 0; i < enclosure_health.sas_module_count; i++) {
        struct sas_module_info *module =
            &enclosure_health.sas_modules[i];
        bool module_active = module->additional_status_valid &&
                             module->phy_count > 0 &&
                             module->sas_address != 0;

        for (size_t j = 0; j < identity_count; j++) {
            if (identity_used[j] ||
                identities[j].active_path != module_active)
                continue;
            copy_bounded_text(module->sysfs_name,
                              sizeof(module->sysfs_name),
                              identities[j].sysfs_name);
            copy_bounded_text(module->vendor, sizeof(module->vendor),
                              identities[j].vendor);
            copy_bounded_text(module->product, sizeof(module->product),
                              identities[j].product);
            copy_bounded_text(module->revision, sizeof(module->revision),
                              identities[j].revision);
            module->active_path = identities[j].active_path;
            identity_used[j] = true;
            break;
        }
    }
}

static void merge_peer_sas_connectors(const char *enclosure_path)
{
    char current_path[PATH_MAX];
    const char *current_host;
    int current_host_number;
    DIR *directory;
    struct dirent *entry;

    if (!realpath(enclosure_path, current_path) ||
        (current_host = strstr(current_path, "/host")) == NULL ||
        sscanf(current_host, "/host%d", &current_host_number) != 1)
        return;
    directory = opendir("/sys/class/enclosure");
    if (!directory)
        return;

    while ((entry = readdir(directory)) != NULL) {
        char candidate_path[PATH_MAX];
        char resolved_path[PATH_MAX];
        const char *candidate_host;
        int candidate_host_number;
        unsigned char configuration[4096];
        unsigned char status[4096];
        unsigned char descriptors[8192];
        struct ses_parser_result peer;
        enum ses_parser_error parse_error;
        bool has_descriptors;
        int descriptor;

        if (entry->d_name[0] == '.')
            continue;
        snprintf(candidate_path, sizeof(candidate_path),
                 "/sys/class/enclosure/%.200s", entry->d_name);
        if (!realpath(candidate_path, resolved_path) ||
            !strcmp(current_path, resolved_path) ||
            (candidate_host = strstr(resolved_path, "/host")) == NULL ||
            sscanf(candidate_host, "/host%d", &candidate_host_number) != 1 ||
            candidate_host_number != current_host_number)
            continue;

        descriptor = open_enclosure_generic(candidate_path);
        if (descriptor < 0)
            continue;
        if (!ses_receive_page(descriptor, 0x01, configuration,
                              sizeof(configuration)) ||
            !ses_receive_page(descriptor, 0x02, status, sizeof(status))) {
            close(descriptor);
            continue;
        }
        has_descriptors = ses_receive_page(
            descriptor, 0x07, descriptors, sizeof(descriptors));
        close(descriptor);

        parse_error = ses_parser_parse(
            &peer, configuration, sizeof(configuration),
            status, sizeof(status),
            has_descriptors ? descriptors : NULL,
            has_descriptors ? sizeof(descriptors) : 0U,
            NULL, 0U, NULL, 0U);
        if (parse_error != SES_PARSER_OK ||
            peer.component_element_count !=
                enclosure_health.ses.component_element_count)
            continue;

        if (ses_parser_merge_sas_connectors(&enclosure_health.ses,
                                            &peer) > 0U)
            break;
    }
    closedir(directory);
}

static void read_enclosure_health(const char *enclosure_path)
{
    char device_path[PATH_MAX];
    char resolved[PATH_MAX];
    int descriptor;
    unsigned char configuration[4096];
    unsigned char status[4096];
    unsigned char element_descriptors[8192];
    unsigned char additional_status[8192];
    unsigned char thresholds[8192];
    unsigned char vpd[256];

    memset(&enclosure_health, 0, sizeof(enclosure_health));
    enclosure_health.hba_pcie_current_width = -1;
    enclosure_health.hba_pcie_max_width = -1;
    enclosure_health.hba_queue_depth = -1;
    enclosure_health.hba_max_queue_depth = -1;
    enclosure_health.hba_reply_queues = -1;
    enclosure_health.hba_resets = -1;
    enclosure_health.hba_host_busy = -1;
    enclosure_health.hba_recovery = -1;
    enclosure_health.hba_aer_correctable = -1;
    enclosure_health.hba_aer_nonfatal = -1;
    enclosure_health.hba_aer_fatal = -1;
    descriptor = open_enclosure_generic(enclosure_path);
    if (descriptor < 0)
        return;

    unsigned char inquiry_command[6] = {0x12, 0, 0, 0, 96, 0};
    unsigned char inquiry[96] = {0};
    if (scsi_execute(descriptor, inquiry_command, sizeof(inquiry_command),
                     inquiry, sizeof(inquiry), SG_DXFER_FROM_DEV)) {
        copy_inquiry_field(enclosure_health.vendor,
                           sizeof(enclosure_health.vendor), inquiry + 8, 8);
        copy_inquiry_field(enclosure_health.product,
                           sizeof(enclosure_health.product), inquiry + 16, 16);
        copy_inquiry_field(enclosure_health.firmware,
                           sizeof(enclosure_health.firmware), inquiry + 32, 4);
    }
    unsigned char serial_command[6] = {0x12, 0x01, 0x80, 0, 0xfc, 0};
    memset(vpd, 0, sizeof(vpd));
    if (scsi_execute(descriptor, serial_command, sizeof(serial_command),
                     vpd, sizeof(vpd), SG_DXFER_FROM_DEV) &&
        vpd[1] == 0x80) {
        size_t serial_length = ((size_t)vpd[2] << 8) | vpd[3];

        if (serial_length > sizeof(vpd) - 4U)
            serial_length = sizeof(vpd) - 4U;
        copy_inquiry_field(enclosure_health.serial,
                           sizeof(enclosure_health.serial),
                           vpd + 4, serial_length);
    }

    if (ses_receive_page(descriptor, 0x01, configuration,
                         sizeof(configuration)) &&
        ses_receive_page(descriptor, 0x02, status, sizeof(status))) {
        bool has_descriptors = ses_receive_page(
            descriptor, 0x07, element_descriptors,
            sizeof(element_descriptors));
        bool has_additional_status = ses_receive_page(
            descriptor, 0x0a, additional_status,
            sizeof(additional_status));
        bool has_thresholds = ses_receive_page(
            descriptor, 0x05, thresholds, sizeof(thresholds));
        enum ses_parser_error parse_error = ses_parser_parse(
            &enclosure_health.ses,
            configuration, sizeof(configuration),
            status, sizeof(status),
            has_descriptors ? element_descriptors : NULL,
            has_descriptors ? sizeof(element_descriptors) : 0,
            has_additional_status ? additional_status : NULL,
            has_additional_status ? sizeof(additional_status) : 0,
            has_thresholds ? thresholds : NULL,
            has_thresholds ? sizeof(thresholds) : 0);

        if (parse_error == SES_PARSER_OK) {
            const struct ses_parser_aggregates *aggregates =
                &enclosure_health.ses.aggregates;

            merge_peer_sas_connectors(enclosure_path);
            enclosure_health.psu_total = aggregates->psu_total;
            enclosure_health.psu_ok = aggregates->psu_ok;
            enclosure_health.fan_total = aggregates->fan_total;
            enclosure_health.fan_ok = aggregates->fan_ok;
            enclosure_health.fan_min_rpm = aggregates->fan_min_rpm;
            enclosure_health.fan_max_rpm = aggregates->fan_max_rpm;
            enclosure_health.temperature_total =
                aggregates->temperature_total;
            enclosure_health.temperature_ok = aggregates->temperature_ok;
            enclosure_health.temperature_max =
                aggregates->temperature_max;
            enclosure_health.voltage_total = aggregates->voltage_total;
            enclosure_health.voltage_ok = aggregates->voltage_ok;
            enclosure_health.voltage_min_centivolts =
                aggregates->voltage_min_centivolts;
            enclosure_health.voltage_max_centivolts =
                aggregates->voltage_max_centivolts;
            enclosure_health.current_total = aggregates->current_total;
            enclosure_health.current_ok = aggregates->current_ok;
            enclosure_health.current_min_centiamps =
                aggregates->current_min_centiamps;
            enclosure_health.current_max_centiamps =
                aggregates->current_max_centiamps;
            enclosure_health.fault_count = aggregates->fault_count;
        } else {
            syslog(LOG_WARNING, "SES page parsing failed for %s: %s",
                   enclosure_path, ses_parser_error_string(parse_error));
        }
    }
    close(descriptor);
    read_sas_module_identities(enclosure_path);

    if (append_path(device_path, sizeof(device_path), enclosure_path,
                    "/device") &&
        realpath(device_path, resolved)) {
        char *host = strstr(resolved, "/host");
        if (host) {
            char base[PATH_MAX];
            char pci_path[PATH_MAX];
            char value[FIELD_LEN];
            int host_number = atoi(host + 5);

            snprintf(base, sizeof(base), "/sys/class/scsi_host/host%d",
                     host_number);
            if (append_path(device_path, sizeof(device_path), base,
                            "/board_name") &&
                read_text_file(device_path, value, sizeof(value)))
                snprintf(enclosure_health.hba_model,
                         sizeof(enclosure_health.hba_model), "%s", value);
            if (append_path(device_path, sizeof(device_path), base,
                            "/version_fw") &&
                read_text_file(device_path, value, sizeof(value)))
                snprintf(enclosure_health.hba_firmware,
                         sizeof(enclosure_health.hba_firmware), "%s", value);
            if (append_path(device_path, sizeof(device_path), base,
                            "/version_bios") &&
                read_text_file(device_path, value, sizeof(value)))
                snprintf(enclosure_health.hba_bios,
                         sizeof(enclosure_health.hba_bios), "%s", value);
            read_optional_text(base, "/version_product",
                               enclosure_health.hba_chip,
                               sizeof(enclosure_health.hba_chip));
            read_optional_text(base, "/active_mode",
                               enclosure_health.hba_mode,
                               sizeof(enclosure_health.hba_mode));
            read_optional_text(base, "/host_sas_address",
                               enclosure_health.hba_sas_address,
                               sizeof(enclosure_health.hba_sas_address));
            read_optional_long(base, "/can_queue",
                               &enclosure_health.hba_queue_depth);
            read_optional_long(base, "/fw_queue_depth",
                               &enclosure_health.hba_max_queue_depth);
            read_optional_long(base, "/reply_queue_count",
                               &enclosure_health.hba_reply_queues);
            read_optional_long(base, "/ioc_reset_count",
                               &enclosure_health.hba_resets);
            read_optional_long(base, "/host_busy",
                               &enclosure_health.hba_host_busy);

            if (append_path(device_path, sizeof(device_path), base,
                            "/device/..") &&
                realpath(device_path, pci_path)) {
                const char *name = strrchr(pci_path, '/');
                char vendor[32] = "";
                char device[32] = "";
                char subsystem_vendor[32] = "";
                char subsystem_device[32] = "";
                char driver_path[PATH_MAX];

                copy_bounded_text(enclosure_health.hba_pci_address,
                                  sizeof(enclosure_health.hba_pci_address),
                                  name ? name + 1 : pci_path);
                read_optional_text(pci_path, "/vendor", vendor,
                                   sizeof(vendor));
                read_optional_text(pci_path, "/device", device,
                                   sizeof(device));
                read_optional_text(pci_path, "/subsystem_vendor",
                                   subsystem_vendor,
                                   sizeof(subsystem_vendor));
                read_optional_text(pci_path, "/subsystem_device",
                                   subsystem_device,
                                   sizeof(subsystem_device));
                if (vendor[0] && device[0])
                    snprintf(enclosure_health.hba_pci_id,
                             sizeof(enclosure_health.hba_pci_id), "%s:%s",
                             !strncmp(vendor, "0x", 2) ? vendor + 2 : vendor,
                             !strncmp(device, "0x", 2) ?
                                 device + 2 : device);
                if (subsystem_vendor[0] && subsystem_device[0])
                    snprintf(enclosure_health.hba_pci_subsystem_id,
                             sizeof(enclosure_health.hba_pci_subsystem_id),
                             "%s:%s",
                             !strncmp(subsystem_vendor, "0x", 2) ?
                                 subsystem_vendor + 2 : subsystem_vendor,
                             !strncmp(subsystem_device, "0x", 2) ?
                                 subsystem_device + 2 : subsystem_device);
                read_optional_text(pci_path, "/current_link_speed",
                                   enclosure_health.hba_pcie_current_speed,
                                   sizeof(enclosure_health.
                                              hba_pcie_current_speed));
                read_optional_text(pci_path, "/max_link_speed",
                                   enclosure_health.hba_pcie_max_speed,
                                   sizeof(enclosure_health.
                                              hba_pcie_max_speed));
                read_optional_long(pci_path, "/current_link_width",
                                   &enclosure_health.
                                        hba_pcie_current_width);
                read_optional_long(pci_path, "/max_link_width",
                                   &enclosure_health.hba_pcie_max_width);
                read_named_counter(pci_path, "/aer_dev_correctable",
                                   "TOTAL_ERR_COR",
                                   &enclosure_health.hba_aer_correctable);
                read_named_counter(pci_path, "/aer_dev_nonfatal",
                                   "TOTAL_ERR_NONFATAL",
                                   &enclosure_health.hba_aer_nonfatal);
                read_named_counter(pci_path, "/aer_dev_fatal",
                                   "TOTAL_ERR_FATAL",
                                   &enclosure_health.hba_aer_fatal);
                find_pci_physical_slot(
                    enclosure_health.hba_pci_address,
                    enclosure_health.hba_physical_slot,
                    sizeof(enclosure_health.hba_physical_slot));
                if (append_path(driver_path, sizeof(driver_path), pci_path,
                                "/driver") &&
                    realpath(driver_path, resolved)) {
                    const char *driver = strrchr(resolved, '/');
                    char module[PATH_MAX];

                    copy_bounded_text(enclosure_health.hba_driver,
                                      sizeof(enclosure_health.hba_driver),
                                      driver ? driver + 1 : resolved);
                    snprintf(module, sizeof(module),
                             "/sys/module/%.100s",
                             enclosure_health.hba_driver);
                    read_optional_text(
                        module, "/version",
                        enclosure_health.hba_driver_version,
                        sizeof(enclosure_health.hba_driver_version));
                    snprintf(device_path, sizeof(device_path),
                             "/sys/kernel/debug/%.100s/scsi_host%d",
                             enclosure_health.hba_driver, host_number);
                    read_optional_long(device_path, "/host_recovery",
                                       &enclosure_health.hba_recovery);
                }
            }
        }
    }
}

static bool read_scsi_health(struct slot *slot, const char *device_path)
{
    unsigned char data[512];
    int descriptor = open(device_path, O_RDONLY | O_NONBLOCK);
    bool found = false;

    if (descriptor < 0)
        return false;
    snprintf(slot->interface, sizeof(slot->interface), "SAS");

    unsigned char standard_inquiry[6] = {0x12, 0, 0, 0, 96, 0};
    memset(data, 0, sizeof(data));
    if (scsi_execute(descriptor, standard_inquiry, sizeof(standard_inquiry),
                     data, 96, SG_DXFER_FROM_DEV)) {
        char product[17];

        memcpy(product, data + 16, 16);
        product[16] = '\0';
        trim(product);
        if (!slot->model[0])
            snprintf(slot->model, sizeof(slot->model), "%s", product);
        memcpy(slot->firmware, data + 32, 4);
        slot->firmware[4] = '\0';
        trim(slot->firmware);
    }

    unsigned char characteristics_inquiry[6] = {
        0x12, 0x01, 0xb1, 0x00, 0x40, 0x00
    };
    memset(data, 0, sizeof(data));
    if (scsi_execute(descriptor, characteristics_inquiry,
                     sizeof(characteristics_inquiry), data, 0x40,
                     SG_DXFER_FROM_DEV) &&
        data[1] == 0xb1) {
        unsigned rotation = ((unsigned)data[4] << 8) | data[5];
        unsigned form = data[7] & 0x0f;
        static const char *forms[] = {
            "unknown", "5.25 inch", "3.5 inch", "2.5 inch",
            "1.8 inch", "<1.8 inch"
        };

        if (rotation > 1 && rotation != 0xffff)
            slot->rpm = rotation;
        else if (rotation == 1)
            slot->rpm = 0;
        if (form < sizeof(forms) / sizeof(forms[0]))
            snprintf(slot->form_factor, sizeof(slot->form_factor), "%s",
                     forms[form]);
    }

    unsigned char inquiry[6] = {0x12, 0x01, 0x80, 0x00, 0xfc, 0x00};
    memset(data, 0, sizeof(data));
    if (scsi_execute(descriptor, inquiry, sizeof(inquiry), data, 0xfc,
                     SG_DXFER_FROM_DEV) &&
        data[1] == 0x80) {
        size_t serial_length = ((size_t)data[2] << 8) | data[3];

        if (serial_length >= sizeof(slot->serial))
            serial_length = sizeof(slot->serial) - 1;
        memcpy(slot->serial, data + 4, serial_length);
        slot->serial[serial_length] = '\0';
        trim(slot->serial);
    }

    if (scsi_log_sense(descriptor, 0x2f, data, sizeof(data))) {
        size_t page_length = ((size_t)data[2] << 8) | data[3];
        size_t offset = 4;
        size_t end = page_length + 4;

        if (end > sizeof(data))
            end = sizeof(data);
        while (offset + 4 <= end) {
            unsigned parameter =
                ((unsigned)data[offset] << 8) | data[offset + 1];
            size_t length = data[offset + 3];

            if (offset + 4 + length > end)
                break;
            if (parameter == 0 && length >= 2) {
                snprintf(slot->smart_health, sizeof(slot->smart_health), "%s",
                         data[offset + 4] == 0 ? "PASSED" : "FAILED");
                if (length >= 3 && data[offset + 6] != 0xff)
                    slot->temperature = data[offset + 6];
                if (length >= 4 && data[offset + 7] != 0xff)
                    slot->temperature_trip = data[offset + 7];
                found = true;
                break;
            }
            offset += 4 + length;
        }
    }

    if (scsi_log_sense(descriptor, 0x15, data, sizeof(data))) {
        uint64_t minutes = UINT64_MAX;
        struct em_background_scan_result background;

        if (data[4] == 0 && data[5] == 0 && data[7] >= 4)
            minutes = ((uint64_t)data[8] << 24) |
                      ((uint64_t)data[9] << 16) |
                      ((uint64_t)data[10] << 8) | data[11];

        if (minutes != UINT64_MAX)
            slot->power_on_hours = (long)(minutes / 60);
        if (em_parse_background_scan(data, sizeof(data), &background) &&
            background.present) {
            slot->sas_background_scan_present = true;
            slot->sas_background_scan_status = background.status;
            slot->sas_background_scan_active = background.status == 1U;
            slot->sas_background_scan_progress_raw =
                background.progress_raw;
            slot->sas_background_scans = background.scans_performed;
            slot->sas_background_medium_scans =
                background.medium_scans_performed;
        }
    }
    if (scsi_log_sense(descriptor, 0x0e, data, sizeof(data))) {
        uint64_t cycles = em_scsi_parameter_value(data, sizeof(data), 4);

        if (cycles != UINT64_MAX)
            slot->power_cycles = (long)cycles;
    }
    if (scsi_log_sense(descriptor, 0x1a, data, sizeof(data))) {
        long *transitions[] = {
            &slot->sas_power_active_transitions,
            &slot->sas_power_idle_a_transitions,
            &slot->sas_power_idle_b_transitions,
            &slot->sas_power_idle_c_transitions,
            &slot->sas_power_standby_z_transitions,
            &slot->sas_power_standby_y_transitions
        };
        const unsigned parameters[] = {1, 2, 3, 4, 8, 9};

        for (size_t i = 0;
             i < sizeof(parameters) / sizeof(parameters[0]); i++) {
            uint64_t value = em_scsi_parameter_value(
                data, sizeof(data), parameters[i]);

            if (value != UINT64_MAX && value <= LONG_MAX)
                *transitions[i] = (long)value;
        }
    }

    long *uncorrected[] = {
        &slot->sas_write_uncorrected,
        &slot->sas_read_uncorrected,
        &slot->sas_verify_uncorrected
    };
    const unsigned pages[] = {0x02, 0x03, 0x05};
    for (size_t i = 0; i < sizeof(pages) / sizeof(pages[0]); i++) {
        if (scsi_log_sense(descriptor, pages[i], data, sizeof(data))) {
            uint64_t errors =
                em_scsi_parameter_value(data, sizeof(data), 6);

            if (errors != UINT64_MAX)
                *uncorrected[i] = (long)errors;
        }
    }
    if (slot->sas_write_uncorrected >= 0 &&
        slot->sas_read_uncorrected >= 0 &&
        slot->sas_verify_uncorrected >= 0)
        slot->uncorrectable = slot->sas_write_uncorrected +
                              slot->sas_read_uncorrected +
                              slot->sas_verify_uncorrected;

    if (scsi_log_sense(descriptor, 0x06, data, sizeof(data))) {
        uint64_t errors = em_scsi_parameter_value(data, sizeof(data), 0);

        if (errors != UINT64_MAX)
            slot->sas_non_medium_errors = (long)errors;
    }

    if (scsi_log_sense(descriptor, 0x10, data, sizeof(data))) {
        bool has_test = false;

        for (int i = 8; i < 24; i++) {
            if (data[i]) {
                has_test = true;
                break;
            }
        }
        if (has_test) {
            unsigned status = data[8] & 0x0f;
            unsigned hours = ((unsigned)data[10] << 8) | data[11];

            snprintf(slot->self_test_history,
                     sizeof(slot->self_test_history),
                     "Last result code 0x%x at %u power-on hours",
                     status, hours);
        } else {
            snprintf(slot->self_test_history,
                     sizeof(slot->self_test_history),
                     "No self-tests logged");
        }
    }

    if (scsi_log_sense(descriptor, 0x18, data, sizeof(data))) {
        struct em_sas_phy_result phy;
        struct em_sas_port_result ports;

        if (em_parse_sas_phy_log(data, sizeof(data), &phy)) {
            slot->sas_link_rate_mbps = phy.link_rate_mbps;
            slot->sas_invalid_dwords = phy.invalid_dwords;
            slot->sas_disparity_errors = phy.disparity_errors;
            slot->sas_loss_sync = phy.loss_sync;
            slot->sas_phy_resets = phy.phy_resets;
        }
        if (em_parse_sas_ports(data, sizeof(data), &ports))
            slot->sas_ports = ports;
    }

    if (scsi_log_sense(descriptor, 0x19, data, sizeof(data)) &&
        data[7] >= 40) {
        slot->read_commands = em_read_be64(data + 8);
        slot->write_commands = em_read_be64(data + 16);
        slot->blocks_written = em_read_be64(data + 24);
        slot->blocks_read = em_read_be64(data + 32);
    }

    unsigned char defects_command[12] = {
        0xb7, 0, 0x08, 0, 0, 0, 0, 0, 0, 8, 0, 0
    };
    unsigned char defects[8] = {0};
    if (scsi_execute(descriptor, defects_command, sizeof(defects_command),
                     defects, sizeof(defects), SG_DXFER_FROM_DEV)) {
        uint32_t defect_bytes =
            ((uint32_t)defects[4] << 24) | ((uint32_t)defects[5] << 16) |
            ((uint32_t)defects[6] << 8) | defects[7];
        unsigned descriptor_size = (defects[1] & 0x07) == 0 ? 4 : 8;

        slot->sas_grown_defects = defect_bytes / descriptor_size;
        slot->reallocated = slot->sas_grown_defects;
    }
    close(descriptor);
    return found;
}

static void read_ata_characteristics(struct slot *slot,
                                     const char *device_path)
{
    unsigned char command[16] = {
        0x85, 0x08, 0x0e, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xec, 0
    };
    unsigned char identify[512] = {0};
    int descriptor = open(device_path, O_RDONLY | O_NONBLOCK);

    if (descriptor < 0)
        return;
    if (scsi_execute(descriptor, command, sizeof(command), identify,
                     sizeof(identify), SG_DXFER_FROM_DEV)) {
        unsigned rotation = identify[434] | ((unsigned)identify[435] << 8);
        unsigned form = identify[336] & 0x0f;
        static const char *forms[] = {
            "unknown", "5.25 inch", "3.5 inch", "2.5 inch",
            "1.8 inch", "<1.8 inch"
        };

        if (rotation > 1 && rotation != 0xffff)
            slot->rpm = rotation;
        else if (rotation == 1)
            slot->rpm = 0;
        if (form < sizeof(forms) / sizeof(forms[0]))
            snprintf(slot->form_factor, sizeof(slot->form_factor), "%s",
                     forms[form]);
    }

    unsigned char log_command[16] = {
        0x85, 0x08, 0x0e, 0, 0xd5, 0, 1, 0, 0x06,
        0, 0x4f, 0, 0xc2, 0, 0xb0, 0
    };
    unsigned char self_test_log[512] = {0};
    if (scsi_execute(descriptor, log_command, sizeof(log_command),
                     self_test_log, sizeof(self_test_log),
                     SG_DXFER_FROM_DEV)) {
        struct em_ata_selftest_result parsed;

        if (!em_parse_ata_selftest(self_test_log, sizeof(self_test_log),
                                   &parsed)) {
            snprintf(slot->self_test_history,
                     sizeof(slot->self_test_history), "Malformed test log");
        } else if (!parsed.present) {
            snprintf(slot->self_test_history,
                     sizeof(slot->self_test_history),
                     "No self-tests logged");
        } else {
            static const char *results[] = {
                "completed without error", "aborted by host",
                "interrupted", "fatal/unknown failure",
                "electrical failure", "servo failure",
                "read failure", "read failure",
                "handling damage"
            };
            const char *result_text =
                parsed.result < sizeof(results) / sizeof(results[0]) ?
                    results[parsed.result] : "vendor-specific result";

            snprintf(slot->self_test_history,
                     sizeof(slot->self_test_history),
                     "Extended/short test %s, %u%% remaining, at %u hours%s",
                     result_text, parsed.remaining_percent,
                     parsed.power_on_hours,
                     parsed.failing_lba ? ", failing LBA recorded" : "");
            if (parsed.failing_lba) {
                size_t used = strlen(slot->self_test_history);
                snprintf(slot->self_test_history + used,
                         sizeof(slot->self_test_history) - used,
                         " (%" PRIu32 ")", parsed.failing_lba);
            }
        }
    }
    close(descriptor);
}

static void read_smart(struct slot *slot)
{
    SkDisk *disk = NULL;
    SkBool available = FALSE;
    SkBool healthy = FALSE;
    const SkIdentifyParsedData *identity;
    const SkSmartParsedData *smart;
    uint64_t value;
    char device_path[PATH_MAX];

    snprintf(device_path, sizeof(device_path), "/dev/%s", slot->device);
    if (sk_disk_open(device_path, &disk) < 0) {
        if (!read_scsi_health(slot, device_path))
            snprintf(slot->smart_health, sizeof(slot->smart_health),
                     geteuid() == 0 ? "unavailable" : "run as root");
        return;
    }
    if (sk_disk_identify_is_available(disk, &available) >= 0 && available &&
        sk_disk_identify_parse(disk, &identity) >= 0) {
        snprintf(slot->model, sizeof(slot->model), "%s", identity->model);
        snprintf(slot->serial, sizeof(slot->serial), "%s", identity->serial);
        snprintf(slot->firmware, sizeof(slot->firmware), "%s",
                 identity->firmware);
        trim(slot->model);
        trim(slot->serial);
    }
    if (sk_disk_get_size(disk, &value) >= 0)
        snprintf(slot->capacity, sizeof(slot->capacity), "%.2f TB",
                 (double)value / 1000000000000.0);
    if (sk_disk_smart_is_available(disk, &available) < 0 || !available ||
        sk_disk_smart_read_data(disk) < 0) {
        sk_disk_free(disk);
        if (!read_scsi_health(slot, device_path))
            snprintf(slot->smart_health, sizeof(slot->smart_health),
                     "unavailable");
        return;
    }
    snprintf(slot->interface, sizeof(slot->interface), "SATA/ATA");
    read_ata_characteristics(slot, device_path);
    if (sk_disk_smart_status(disk, &healthy) >= 0)
        snprintf(slot->smart_health, sizeof(slot->smart_health), "%s",
                 healthy ? "PASSED" : "FAILED");
    sk_disk_smart_parse_attributes(disk, parse_smart_attribute, slot);
    if (sk_disk_smart_parse(disk, &smart) >= 0) {
        snprintf(slot->smart_test, sizeof(slot->smart_test), "%s",
                 sk_smart_self_test_execution_status_to_string(
                     smart->self_test_execution_status));
        if (smart->self_test_execution_status ==
            SK_SMART_SELF_TEST_EXECUTION_STATUS_INPROGRESS) {
            size_t used = strlen(slot->smart_test);
            snprintf(slot->smart_test + used, sizeof(slot->smart_test) - used,
                     " (%u%% remaining)",
                     smart->self_test_execution_percent_remaining);
        }
    }
    sk_disk_free(disk);
}

static void determine_severity(struct slot *slot)
{
    if (!slot->device[0]) {
        slot->severity = SEV_EMPTY;
        return;
    }
    if (strcasecmp(slot->enclosure_status, "OK") != 0) {
        slot->severity = SEV_CRIT;
        return;
    }
    if (strstr(slot->smart_health, "FAILED") ||
        strstr(slot->smart_health, "BAD") ||
        slot->pending >= limits.crit_pending ||
        slot->temperature >= limits.crit_temperature ||
        (slot->zfs_state[0] && strcasecmp(slot->zfs_state, "ONLINE"))) {
        slot->severity = SEV_CRIT;
        return;
    }
    if (slot->reallocated >= limits.warn_reallocated ||
        slot->uncorrectable >= limits.warn_uncorrectable ||
        slot->temperature >= limits.warn_temperature ||
        slot->zfs_read > 0 || slot->zfs_write > 0 ||
        slot->zfs_checksum > 0) {
        slot->severity = SEV_WARN;
        return;
    }
    if (!strcmp(slot->smart_health, "PASSED") ||
        !strcmp(slot->smart_health, "OK")) {
        slot->severity = SEV_OK;
        return;
    }
    slot->severity = SEV_UNKNOWN;
}

static int compare_slots(const void *left, const void *right)
{
    const struct slot *a = left;
    const struct slot *b = right;

    return a->ses_slot - b->ses_slot;
}

static void mark_firmware_mismatches(struct slot *slots, int count)
{
    for (int i = 0; i < count; i++) {
        const char *majority = NULL;
        int majority_count = 0;

        if (!slots[i].model[0] || !slots[i].firmware[0])
            continue;
        for (int j = 0; j < count; j++) {
            int candidate_count = 0;

            if (strcmp(slots[i].model, slots[j].model) ||
                !slots[j].firmware[0])
                continue;
            for (int k = 0; k < count; k++) {
                if (!strcmp(slots[i].model, slots[k].model) &&
                    !strcmp(slots[j].firmware, slots[k].firmware))
                    candidate_count++;
            }
            if (candidate_count > majority_count) {
                majority = slots[j].firmware;
                majority_count = candidate_count;
            }
        }
        slots[i].firmware_mismatch =
            majority && strcmp(slots[i].firmware, majority);
    }
}

static void correlate_zfs(struct slot *slots, int count);

static int scan_enclosure(const char *enclosure_path, struct slot *slots,
                          size_t capacity)
{
    DIR *directory = opendir(enclosure_path);
    struct dirent *entry;
    int count = 0;

    if (!directory)
        return -1;
    while ((entry = readdir(directory)) != NULL && count < (int)capacity) {
        struct slot *slot;
        char slot_path[PATH_MAX + NAME_MAX + 2];
        char path[PATH_MAX + NAME_MAX + 16];
        char number[32];

        if (!is_number(entry->d_name))
            continue;
        slot = &slots[count];
        memset(slot, 0, sizeof(*slot));
        slot->reallocated = -1;
        slot->pending = -1;
        slot->uncorrectable = -1;
        slot->temperature = -1;
        slot->power_on_hours = -1;
        slot->power_cycles = -1;
        slot->crc_errors = -1;
        slot->sas_read_uncorrected = -1;
        slot->sas_write_uncorrected = -1;
        slot->sas_verify_uncorrected = -1;
        slot->sas_non_medium_errors = -1;
        slot->sas_grown_defects = -1;
        slot->logical_block_size = -1;
        slot->physical_block_size = -1;
        slot->rotational = -1;
        slot->rpm = -1;
        slot->load_cycles = -1;
        slot->blocks_read = UINT64_MAX;
        slot->blocks_written = UINT64_MAX;
        slot->read_commands = UINT64_MAX;
        slot->write_commands = UINT64_MAX;
        slot->temperature_trip = -1;
        slot->sas_link_rate_mbps = -1;
        slot->sas_invalid_dwords = -1;
        slot->sas_disparity_errors = -1;
        slot->sas_loss_sync = -1;
        slot->sas_phy_resets = -1;
        slot->sas_background_scans = -1;
        slot->sas_background_medium_scans = -1;
        slot->sas_power_active_transitions = -1;
        slot->sas_power_idle_a_transitions = -1;
        slot->sas_power_idle_b_transitions = -1;
        slot->sas_power_idle_c_transitions = -1;
        slot->sas_power_standby_z_transitions = -1;
        slot->sas_power_standby_y_transitions = -1;
        slot->zfs_read = -1;
        slot->zfs_write = -1;
        slot->zfs_checksum = -1;
        slot->locate = -1;
        slot->power_status = -1;

        if (!build_path(slot_path, sizeof(slot_path), enclosure_path,
                        entry->d_name, ""))
            continue;
        if (!append_path(path, sizeof(path), slot_path, "/slot"))
            continue;
        if (!read_text_file(path, number, sizeof(number)))
            continue;
        slot->ses_slot = atoi(number);

        if (!append_path(path, sizeof(path), slot_path, "/status"))
            continue;
        if (!read_text_file(path, slot->enclosure_status,
                            sizeof(slot->enclosure_status)))
            snprintf(slot->enclosure_status,
                     sizeof(slot->enclosure_status), "unknown");

        if (find_block_device(slot_path, slot->device, sizeof(slot->device))) {
            read_smart(slot);
            read_sysfs_identity(slot);
        }
        if (append_path(path, sizeof(path), slot_path, "/locate")) {
            char locate[16];

            if (read_text_file(path, locate, sizeof(locate)))
                slot->locate = atoi(locate);
        }
        if (append_path(path, sizeof(path), slot_path, "/power_status")) {
            char power_status[16];

            if (read_text_file(path, power_status, sizeof(power_status))) {
                if (!strcmp(power_status, "on"))
                    slot->power_status = 1;
                else if (!strcmp(power_status, "off"))
                    slot->power_status = 0;
            }
        }
        determine_severity(slot);
        count++;
    }
    closedir(directory);
    qsort(slots, (size_t)count, sizeof(*slots), compare_slots);
    mark_firmware_mismatches(slots, count);
    correlate_zfs(slots, count);
    return count;
}

struct zfs_context {
    struct slot *slots;
    int count;
};

static void correlate_zfs_vdev(nvlist_t *vdev, const char *pool_name,
                               const char *top_vdev,
                               struct zfs_context *context)
{
    nvlist_t **children;
    uint_t child_count;
    const char *path = NULL;
    const char *devid = NULL;
    uint64_t *statistics;
    uint_t statistics_count;

    nvlist_lookup_string(vdev, ZPOOL_CONFIG_PATH, &path);
    nvlist_lookup_string(vdev, ZPOOL_CONFIG_DEVID, &devid);
    if (path || devid) {
        for (int i = 0; i < context->count; i++) {
            char scsi_id[FIELD_LEN + 2];
            const vdev_stat_t *stats;

            if (!context->slots[i].wwn[0])
                continue;
            snprintf(scsi_id, sizeof(scsi_id), "3%s",
                     context->slots[i].wwn);
            if ((!path || !strstr(path, scsi_id)) &&
                (!devid || !strstr(devid, scsi_id)))
                continue;
            snprintf(context->slots[i].zfs_pool,
                     sizeof(context->slots[i].zfs_pool), "%s", pool_name);
            snprintf(context->slots[i].zfs_vdev,
                     sizeof(context->slots[i].zfs_vdev), "%s", top_vdev);
            if (nvlist_lookup_uint64_array(
                    vdev, ZPOOL_CONFIG_VDEV_STATS, &statistics,
                    &statistics_count) == 0 &&
                statistics_count * sizeof(uint64_t) >= sizeof(vdev_stat_t)) {
                stats = (const vdev_stat_t *)statistics;
                snprintf(context->slots[i].zfs_state,
                         sizeof(context->slots[i].zfs_state), "%s",
                         zpool_state_to_name((vdev_state_t)stats->vs_state,
                                            (vdev_aux_t)stats->vs_aux));
                context->slots[i].zfs_read = (long)stats->vs_read_errors;
                context->slots[i].zfs_write = (long)stats->vs_write_errors;
                context->slots[i].zfs_checksum =
                    (long)stats->vs_checksum_errors;
            }
        }
    }
    if (nvlist_lookup_nvlist_array(vdev, ZPOOL_CONFIG_CHILDREN, &children,
                                   &child_count) == 0) {
        for (uint_t i = 0; i < child_count; i++)
            correlate_zfs_vdev(children[i], pool_name, top_vdev, context);
    }
}

static int iterate_zfs_pool(zpool_handle_t *pool_handle, void *userdata)
{
    struct zfs_context *context = userdata;
    nvlist_t *configuration = zpool_get_config(pool_handle, NULL);
    nvlist_t *root;
    nvlist_t **children;
    uint_t child_count;
    const char *pool_name = zpool_get_name(pool_handle);

    if (configuration &&
        nvlist_lookup_nvlist(configuration, ZPOOL_CONFIG_VDEV_TREE,
                             &root) == 0 &&
        nvlist_lookup_nvlist_array(root, ZPOOL_CONFIG_CHILDREN, &children,
                                   &child_count) == 0) {
        for (uint_t i = 0; i < child_count; i++) {
            char top_vdev[FIELD_LEN];
            const char *type = NULL;
            uint64_t id = i;
            uint64_t parity = 0;

            nvlist_lookup_string(children[i], ZPOOL_CONFIG_TYPE, &type);
            nvlist_lookup_uint64(children[i], ZPOOL_CONFIG_ID, &id);
            nvlist_lookup_uint64(children[i], ZPOOL_CONFIG_NPARITY, &parity);
            if (type && !strcmp(type, "raidz") && parity > 0)
                snprintf(top_vdev, sizeof(top_vdev), "raidz%llu-%llu",
                         (unsigned long long)parity,
                         (unsigned long long)id);
            else
                snprintf(top_vdev, sizeof(top_vdev), "%s-%llu",
                         type ? type : "vdev", (unsigned long long)id);
            correlate_zfs_vdev(children[i], pool_name, top_vdev, context);
        }
    }
    zpool_close(pool_handle);
    return 0;
}

static void correlate_zfs(struct slot *slots, int count)
{
    struct zfs_context context = {slots, count};
    libzfs_handle_t *handle;

    handle = libzfs_init();
    if (handle) {
        zpool_iter(handle, iterate_zfs_pool, &context);
        libzfs_fini(handle);
    }
    for (int i = 0; i < count; i++)
        determine_severity(&slots[i]);
}

static const char *severity_name(enum severity severity)
{
    switch (severity) {
    case SEV_EMPTY:
        return "EMPTY";
    case SEV_OK:
        return "OK";
    case SEV_WARN:
        return "WARN";
    case SEV_CRIT:
        return "CRIT";
    default:
        return "UNKNOWN";
    }
}

static const char *severity_color(enum severity severity)
{
    if (!use_color)
        return "";
    switch (severity) {
    case SEV_OK:
        return "\033[32m";
    case SEV_WARN:
        return "\033[33m";
    case SEV_CRIT:
        return "\033[1;31m";
    case SEV_EMPTY:
        return "\033[2m";
    default:
        return "\033[36m";
    }
}

static const char *color_reset(void)
{
    return use_color ? "\033[0m" : "";
}

static void card_line(const struct slot *slot, int line)
{
    char content[CARD_WIDTH + 1] = "";
    char inner[64] = "";
    unsigned int bay = (unsigned int)(slot->ses_slot + 1);

    switch (line) {
    case 0:
        snprintf(content, sizeof(content), "+-- Bay %02u --------+", bay % 100U);
        break;
    case 1:
        snprintf(inner, sizeof(inner), " %-4s %-9s",
                 slot->device[0] ? slot->device : "-",
                 severity_name(slot->severity));
        snprintf(content, sizeof(content), "|%-18.18s|", inner);
        break;
    case 2:
        if (!slot->device[0])
            snprintf(inner, sizeof(inner), " empty");
        else if (!strcmp(slot->interface, "SAS"))
            snprintf(inner, sizeof(inner), " %ldC G%ld U%ld",
                     slot->temperature, slot->sas_grown_defects,
                     slot->uncorrectable);
        else
            snprintf(inner, sizeof(inner), " %ldC R%ld P%ld",
                     slot->temperature, slot->reallocated, slot->pending);
        snprintf(content, sizeof(content), "|%-18.18s|", inner);
        break;
    case 3:
        snprintf(inner, sizeof(inner), " %s",
                 slot->serial[0] ? slot->serial : slot->enclosure_status);
        snprintf(content, sizeof(content), "|%-18.18s|", inner);
        break;
    default:
        snprintf(content, sizeof(content), "+------------------+");
        break;
    }
    printf("%s%-*s%s", severity_color(slot->severity), CARD_WIDTH, content,
           color_reset());
}

static int terminal_columns(void)
{
    struct winsize size;

    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &size) == 0 && size.ws_col > 0)
        return size.ws_col;
    return 80;
}

static void render_list(const struct slot *slots, int count)
{
    printf("%-4s %-5s %-8s %-12s %6s %6s %6s %5s %s\n",
           "BAY", "DEV", "STATUS", "SERIAL", "REALLOC", "PEND", "UNCORR",
           "TEMP", "MODEL");
    for (int i = 0; i < count; i++) {
        const struct slot *slot = &slots[i];

        printf("%s%-4d %-5s %-8s %-12.12s %6ld %6ld %6ld %4ldC %s%s\n",
               severity_color(slot->severity), slot->ses_slot + 1,
               slot->device[0] ? slot->device : "-",
               severity_name(slot->severity), slot->serial,
               slot->reallocated, slot->pending, slot->uncorrectable,
               slot->temperature, slot->model, color_reset());
    }
}

static int compare_display_slots(const void *left, const void *right)
{
    const struct slot *a = left;
    const struct slot *b = right;

    if (sort_mode == 1 && a->severity != b->severity) {
        static const int rank[] = {
            [SEV_EMPTY] = 0,
            [SEV_OK] = 1,
            [SEV_UNKNOWN] = 2,
            [SEV_WARN] = 3,
            [SEV_CRIT] = 4
        };
        return rank[b->severity] - rank[a->severity];
    }
    if (sort_mode == 2 && a->temperature != b->temperature)
        return a->temperature < b->temperature ? 1 : -1;
    return a->ses_slot - b->ses_slot;
}

static void render_filtered_list(const struct slot *slots, int count)
{
    struct slot visible[MAX_SLOTS];
    int visible_count = 0;

    for (int i = 0; i < count; i++) {
        if (filter_problems &&
            slots[i].severity != SEV_WARN && slots[i].severity != SEV_CRIT)
            continue;
        visible[visible_count++] = slots[i];
    }
    qsort(visible, (size_t)visible_count, sizeof(*visible),
          compare_display_slots);
    render_list(visible, visible_count);
}

static void render_grid(const struct slot *slots, int count, int columns)
{
    int rows = (count + columns - 1) / columns;

    for (int row = 0; row < rows; row++) {
        for (int line = 0; line < 5; line++) {
            for (int column = 0; column < columns; column++) {
                int index = row * columns + column;

                if (index < count)
                    card_line(&slots[index], line);
                if (index < count - 1 && column != columns - 1)
                    putchar(' ');
            }
            putchar('\n');
        }
    }
}

static void render_alerts(const struct slot *slots, int count)
{
    bool found = false;

    printf("\nAlerts:\n");
    for (int i = 0; i < count; i++) {
        const struct slot *slot = &slots[i];

        if (slot->severity != SEV_WARN && slot->severity != SEV_CRIT)
            continue;
        found = true;
        printf("  %sBay %d / %s / %s: SMART=%s, realloc=%ld, "
               "pending=%ld, uncorrectable=%ld, enclosure=%s%s\n",
               severity_color(slot->severity), slot->ses_slot + 1,
               slot->device, slot->serial, slot->smart_health,
               slot->reallocated, slot->pending, slot->uncorrectable,
               slot->enclosure_status, color_reset());
    }
    for (int i = 0; i < count; i++) {
        if (!slots[i].firmware_mismatch)
            continue;
        found = true;
        printf("  Bay %d / %s: firmware %s differs from the model %s majority\n",
               slots[i].ses_slot + 1, slots[i].device, slots[i].firmware,
               slots[i].model);
    }
    if (enclosure_health.fault_count > 0) {
        found = true;
        printf("  Enclosure reports %d noncritical/critical/unrecoverable "
               "component status%s; press [h] for sensor health\n",
               enclosure_health.fault_count,
               enclosure_health.fault_count == 1 ? "" : "es");
    }
    if (!found)
        printf("  None\n");
}

static const struct slot *find_bay(const struct slot *slots, int count, int bay)
{
    for (int i = 0; i < count; i++) {
        if (slots[i].ses_slot + 1 == bay)
            return &slots[i];
    }
    return NULL;
}

static void print_counter(const char *label, long value)
{
    if (value >= 0)
        printf("  %-24s %ld\n", label, value);
    else
        printf("  %-24s unavailable\n", label);
}

static void render_trend(const struct slot *slot)
{
    FILE *file = fopen(HISTORY_FILE, "r");
    char line[512];
    time_t cutoff = time(NULL) - 24 * 60 * 60;
    long minimum = LONG_MAX, maximum = LONG_MIN;
    long retained_peak = LONG_MIN;
    long first_reallocated = -1, last_reallocated = -1;
    long first_pending = -1, last_pending = -1;
    int samples = 0;

    if (!file) {
        printf("  24-hour trend            unavailable\n");
        return;
    }
    while (fgets(line, sizeof(line), file)) {
        long timestamp, temperature, reallocated, pending, uncorrectable;
        int bay, severity;
        char serial[FIELD_LEN];

        if (sscanf(line, "%ld,%d,%127[^,],%ld,%ld,%ld,%ld,%d",
                   &timestamp, &bay, serial, &temperature, &reallocated,
                   &pending, &uncorrectable, &severity) != 8)
            continue;
        (void)bay;
        (void)uncorrectable;
        (void)severity;
        if (strcmp(serial, slot->serial))
            continue;
        if (temperature >= 0 && temperature > retained_peak)
            retained_peak = temperature;
        if (timestamp < cutoff)
            continue;
        if (temperature >= 0) {
            if (temperature < minimum)
                minimum = temperature;
            if (temperature > maximum)
                maximum = temperature;
        }
        if (samples == 0) {
            first_reallocated = reallocated;
            first_pending = pending;
        }
        last_reallocated = reallocated;
        last_pending = pending;
        samples++;
    }
    fclose(file);
    if (samples == 0) {
        printf("  24-hour trend            collecting samples\n");
        return;
    }
    printf("  24-hour trend            %d samples", samples);
    if (minimum != LONG_MAX)
        printf(", temp %ld-%ldC", minimum, maximum);
    if (retained_peak != LONG_MIN)
        printf(", 90-day peak %ldC", retained_peak);
    if (first_reallocated >= 0 && last_reallocated >= 0)
        printf(", realloc delta %+ld", last_reallocated - first_reallocated);
    if (first_pending >= 0 && last_pending >= 0)
        printf(", pending delta %+ld", last_pending - first_pending);
    putchar('\n');
}

static void render_drive_details(const struct slot *slots, int count, int bay)
{
    const struct slot *slot;

    if (bay <= 0)
        return;
    slot = find_bay(slots, count, bay);
    if (!slot) {
        printf("\nDrive details: Bay %d is not present in this enclosure.\n", bay);
        return;
    }

    printf("\n%sDrive details: Bay %02d%s\n",
           severity_color(slot->severity), bay, color_reset());
    printf("  Device / status          %s / %s\n",
           slot->device[0] ? slot->device : "empty",
           severity_name(slot->severity));
    printf("  Model                    %s\n",
           slot->model[0] ? slot->model : "unavailable");
    printf("  Serial                   %s\n",
           slot->serial[0] ? slot->serial : "unavailable");
    printf("  WWN                      %s\n",
           slot->wwn[0] ? slot->wwn : "unavailable");
    printf("  Interface                %s\n",
           slot->interface[0] ? slot->interface : "unknown");
    printf("  Firmware                 %s%s\n",
           slot->firmware[0] ? slot->firmware : "unavailable",
           slot->firmware_mismatch ? " (model mismatch)" : "");
    printf("  Geometry                 %ld-byte logical / %ld-byte physical\n",
           slot->logical_block_size, slot->physical_block_size);
    printf("  Media                    %s, ",
           slot->form_factor[0] ? slot->form_factor : "unknown form factor");
    if (slot->rpm > 0)
        printf("%ld RPM\n", slot->rpm);
    else if (slot->rpm == 0)
        printf("solid state\n");
    else
        printf("rotation rate unavailable\n");
    printf("  Provisioning             %s\n",
           slot->provisioning[0] ? slot->provisioning : "unavailable");
    printf("  Capacity                 %s\n",
           slot->capacity[0] ? slot->capacity : "unavailable");
    printf("  Enclosure status         %s\n", slot->enclosure_status);
    printf("  SMART overall health     %s\n",
           slot->smart_health[0] ? slot->smart_health : "unavailable");
    printf("  SMART self-test          %s\n",
           slot->smart_test[0] ? slot->smart_test : "unavailable");
    printf("  Locate LED               %s\n",
           slot->locate > 0 ? "on" : slot->locate == 0 ? "off" : "unavailable");
    printf("  Slot power               %s\n",
           slot->power_status > 0 ? "on" :
           slot->power_status == 0 ? "off" : "unavailable");
    printf("  ZFS pool / vdev          %s / %s\n",
           slot->zfs_pool[0] ? slot->zfs_pool : "not found",
           slot->zfs_vdev[0] ? slot->zfs_vdev : "not found");
    printf("  ZFS state / R/W/C        %s / %ld/%ld/%ld\n",
           slot->zfs_state[0] ? slot->zfs_state : "unavailable",
           slot->zfs_read, slot->zfs_write, slot->zfs_checksum);
    print_counter("Temperature (C)", slot->temperature);
    print_counter("Temperature trip (C)", slot->temperature_trip);
    printf("  Configured temp limits   warning %ldC / critical %ldC\n",
           limits.warn_temperature, limits.crit_temperature);
    print_counter("Power-on hours", slot->power_on_hours);
    print_counter("Power cycles", slot->power_cycles);
    if (!strcmp(slot->interface, "SAS")) {
        print_counter("Grown defects", slot->sas_grown_defects);
        print_counter("Read uncorrected errors", slot->sas_read_uncorrected);
        print_counter("Write uncorrected errors", slot->sas_write_uncorrected);
        print_counter("Verify uncorrected errors",
                      slot->sas_verify_uncorrected);
        print_counter("Non-medium errors", slot->sas_non_medium_errors);
        print_counter("SAS link rate (Mbps)", slot->sas_link_rate_mbps);
        print_counter("SAS invalid DWORDs", slot->sas_invalid_dwords);
        print_counter("SAS disparity errors", slot->sas_disparity_errors);
        print_counter("SAS loss of sync", slot->sas_loss_sync);
        print_counter("SAS PHY resets", slot->sas_phy_resets);
        for (size_t i = 0; i < slot->sas_ports.count; i++) {
            const struct em_sas_port *port = &slot->sas_ports.ports[i];

            printf("  SAS target port %-8u ",
                   port->relative_target_port);
            if (port->attached_sas_address != 0) {
                if (port->link_rate_mbps > 0)
                    printf("%.1f Gbit/s, ",
                           port->link_rate_mbps / 1000.0);
                printf("local 0x%016" PRIx64 ", expander 0x%016" PRIx64
                       " PHY %u\n",
                       port->sas_address, port->attached_sas_address,
                       port->attached_phy_identifier);
            } else {
                printf("unattached, local 0x%016" PRIx64 "\n",
                       port->sas_address);
            }
        }
        if (slot->sas_background_scan_present)
            printf("  Background media scan    status %u%s, %.2f%%, "
                   "%ld scans\n",
                   slot->sas_background_scan_status,
                   slot->sas_background_scan_active ? " (active)" : "",
                   slot->sas_background_scan_progress_raw *
                       100.0 / 65536.0,
                   slot->sas_background_scans);
        if (slot->sas_power_active_transitions >= 0)
            printf("  Power transitions        active %ld, idle A/B/C "
                   "%ld/%ld/%ld, standby Z/Y %ld/%ld\n",
                   slot->sas_power_active_transitions,
                   slot->sas_power_idle_a_transitions,
                   slot->sas_power_idle_b_transitions,
                   slot->sas_power_idle_c_transitions,
                   slot->sas_power_standby_z_transitions,
                   slot->sas_power_standby_y_transitions);
    } else {
        print_counter("Reallocated sectors", slot->reallocated);
        print_counter("Pending sectors", slot->pending);
        print_counter("Offline uncorrectable", slot->uncorrectable);
        print_counter("UDMA CRC errors", slot->crc_errors);
        print_counter("Load/unload cycles", slot->load_cycles);
    }
    printf("  Self-test history        %s\n",
           slot->self_test_history[0] ? slot->self_test_history :
                                        "No completed test data available");
    if (slot->blocks_read != UINT64_MAX && slot->logical_block_size > 0)
        printf("  Lifetime read            %.3f TB (%" PRIu64 " blocks)\n",
               (double)slot->blocks_read * slot->logical_block_size /
                   1000000000000.0,
               slot->blocks_read);
    if (slot->blocks_written != UINT64_MAX && slot->logical_block_size > 0)
        printf("  Lifetime written         %.3f TB (%" PRIu64 " blocks)\n",
               (double)slot->blocks_written * slot->logical_block_size /
                   1000000000000.0,
               slot->blocks_written);
    if (slot->read_commands != UINT64_MAX)
        printf("  Read commands            %" PRIu64 "\n",
               slot->read_commands);
    if (slot->write_commands != UINT64_MAX)
        printf("  Write commands           %" PRIu64 "\n",
               slot->write_commands);
    render_trend(slot);

    printf("  Assessment               ");
    if (!slot->device[0]) {
        printf("No drive is installed.\n");
    } else if (slot->severity == SEV_OK) {
        printf("No monitored enclosure or SMART faults detected.\n");
    } else if (slot->severity == SEV_UNKNOWN) {
        printf("Complete SMART data is unavailable; run as root.\n");
    } else {
        bool first = true;

        if (strcasecmp(slot->enclosure_status, "OK") != 0) {
            printf("Enclosure reports %s", slot->enclosure_status);
            first = false;
        }

        if (strstr(slot->smart_health, "FAILED") ||
            strstr(slot->smart_health, "BAD")) {
            printf("%sSMART self-assessment failed", first ? "" : "; ");
            first = false;
        }
        if (slot->pending > 0) {
            printf("%s%ld sector%s currently unreadable and awaiting "
                   "reallocation", first ? "" : "; ", slot->pending,
                   slot->pending == 1 ? " is" : "s are");
            first = false;
        }
        if (slot->temperature >= limits.crit_temperature) {
            printf("%stemperature %ldC exceeds critical threshold %ldC",
                   first ? "" : "; ", slot->temperature,
                   limits.crit_temperature);
            first = false;
        } else if (slot->temperature >= limits.warn_temperature) {
            printf("%stemperature %ldC exceeds warning threshold %ldC",
                   first ? "" : "; ", slot->temperature,
                   limits.warn_temperature);
            first = false;
        }
        if (slot->zfs_state[0] && strcasecmp(slot->zfs_state, "ONLINE")) {
            printf("%sZFS state is %s", first ? "" : "; ", slot->zfs_state);
            first = false;
        }
        if (slot->zfs_read > 0 || slot->zfs_write > 0 ||
            slot->zfs_checksum > 0) {
            printf("%sZFS has R/W/C errors %ld/%ld/%ld", first ? "" : "; ",
                   slot->zfs_read, slot->zfs_write, slot->zfs_checksum);
            first = false;
        }
        if (slot->uncorrectable > 0) {
            if (!strcmp(slot->interface, "SAS"))
                printf("%s%ld total uncorrected SCSI error%s",
                       first ? "" : "; ", slot->uncorrectable,
                       slot->uncorrectable == 1 ? "" : "s");
            else
                printf("%s%ld offline-uncorrectable sector%s",
                       first ? "" : "; ", slot->uncorrectable,
                       slot->uncorrectable == 1 ? "" : "s");
            first = false;
        }
        if (slot->reallocated > 0) {
            if (!strcmp(slot->interface, "SAS"))
                printf("%s%ld grown defect%s", first ? "" : "; ",
                       slot->sas_grown_defects,
                       slot->sas_grown_defects == 1 ? "" : "s");
            else
                printf("%s%ld sector%s already reallocated",
                       first ? "" : "; ", slot->reallocated,
                       slot->reallocated == 1 ? "" : "s");
            first = false;
        }
        if (slot->crc_errors > 0)
            printf("%s%ld recorded interface CRC error%s",
                   first ? "" : "; ", slot->crc_errors,
                   slot->crc_errors == 1 ? "" : "s");
        printf(".\n");
    }
    if (show_detail_events && detail_events[0])
        printf("\nRecent events for Bay %02d:\n%s", bay, detail_events);
    if (show_replacement_workflow) {
        printf("\nReplacement workflow for Bay %02d:\n", bay);
        printf("  1. Confirm backups and verify the pool/vdev state shown "
               "above.\n");
        printf("  2. Turn on the locate LED with [l] and physically verify "
               "the bay.\n");
        printf("  3. Record the stable WWN: %s\n",
               slot->wwn[0] ? slot->wwn : "<unavailable>");
        printf("  4. Offline and replace the selected vdev using your "
               "approved storage procedure.\n");
        printf("  5. Return here to monitor ZFS state and error counters.\n");
    }
}

static bool initialize_history(void)
{
    FILE *source;
    FILE *destination;
    char temporary[PATH_MAX];
    char line[512];
    time_t cutoff = time(NULL) - HISTORY_RETENTION;

    if (mkdir(HISTORY_DIR, 0755) != 0 && errno != EEXIST) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "History disabled: cannot create %s: %s",
                 HISTORY_DIR, strerror(errno));
        return false;
    }
    source = fopen(HISTORY_FILE, "r");
    if (!source)
        return errno == ENOENT;
    snprintf(temporary, sizeof(temporary), "%s.tmp", HISTORY_FILE);
    destination = fopen(temporary, "w");
    if (!destination) {
        fclose(source);
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "History retention failed: %s", strerror(errno));
        return false;
    }
    while (fgets(line, sizeof(line), source)) {
        long timestamp;

        if (sscanf(line, "%ld,", &timestamp) == 1 && timestamp >= cutoff)
            fputs(line, destination);
    }
    fclose(source);
    if (fclose(destination) != 0 || rename(temporary, HISTORY_FILE) != 0) {
        unlink(temporary);
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "History retention failed: %s", strerror(errno));
        return false;
    }
    return true;
}

static void record_history(const char *enclosure_path,
                           const struct slot *slots, int count, bool force)
{
    time_t now = time(NULL);
    FILE *file;

    if (!force && last_history_sample &&
        now - last_history_sample < HISTORY_INTERVAL)
        return;
    file = fopen(HISTORY_FILE, "a");
    if (!file) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "History write failed: %s", strerror(errno));
        return;
    }
    for (int i = 0; i < count; i++) {
        if (!slots[i].device[0] || !slots[i].serial[0])
            continue;
        fprintf(file, "%ld,%d,%s,%ld,%ld,%ld,%ld,%d\n",
                (long)now, slots[i].ses_slot + 1, slots[i].serial,
                slots[i].temperature, slots[i].reallocated,
                slots[i].pending, slots[i].uncorrectable,
                slots[i].severity);
    }
    if (fclose(file) != 0) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "History write failed: %s", strerror(errno));
        return;
    }
    file = fopen(HBA_HISTORY_FILE, "a");
    if (!file) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "HBA history write failed: %s", strerror(errno));
        return;
    }
    fprintf(file, "%ld,%s,%s,%ld,%ld,%ld,%ld,%ld\n",
            (long)now, enclosure_path,
            enclosure_health.hba_pci_address,
            enclosure_health.hba_pcie_current_width,
            enclosure_health.hba_resets,
            enclosure_health.hba_aer_correctable,
            enclosure_health.hba_aer_nonfatal,
            enclosure_health.hba_aer_fatal);
    if (fclose(file) != 0) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "HBA history write failed: %s", strerror(errno));
        return;
    }
    last_history_sample = now;
}

static void notify_health_changes(const struct slot *slots, int count)
{
    static struct {
        char serial[FIELD_LEN];
        enum severity severity;
    } previous[MAX_SLOTS];
    static int previous_count;

    if (previous_count == 0) {
        for (int i = 0; i < count && i < MAX_SLOTS; i++) {
            snprintf(previous[i].serial, sizeof(previous[i].serial), "%s",
                     slots[i].serial);
            previous[i].severity = slots[i].severity;
        }
        previous_count = count;
        return;
    }
    for (int i = 0; i < count; i++) {
        for (int j = 0; j < previous_count; j++) {
            if (!slots[i].serial[0] ||
                strcmp(slots[i].serial, previous[j].serial))
                continue;
            if (slots[i].severity != previous[j].severity) {
                snprintf(runtime_warning, sizeof(runtime_warning),
                         "Bay %02d health changed from %s to %s",
                         slots[i].ses_slot + 1,
                         severity_name(previous[j].severity),
                         severity_name(slots[i].severity));
                syslog(LOG_WARNING, "%s", runtime_warning);
                previous[j].severity = slots[i].severity;
            }
            break;
        }
    }
}

static bool append_text(char *buffer, size_t capacity, size_t *used,
                        const char *format, ...)
{
    va_list arguments;
    int written;

    if (*used >= capacity)
        return false;
    va_start(arguments, format);
    written = vsnprintf(buffer + *used, capacity - *used, format, arguments);
    va_end(arguments);
    if (written < 0 || (size_t)written >= capacity - *used)
        return false;
    *used += (size_t)written;
    return true;
}

static bool ses_descriptor_value(const char *descriptor, const char *key,
                                 char *value, size_t value_size)
{
    char pattern[16];
    const char *start;
    const char *end;
    size_t length;

    if (snprintf(pattern, sizeof(pattern), "%s=", key) >=
        (int)sizeof(pattern))
        return false;
    start = strstr(descriptor, pattern);
    if (!start)
        return false;
    start += strlen(pattern);
    end = strchr(start, ';');
    if (!end)
        end = start + strlen(start);
    while (end > start && end[-1] == ' ')
        end--;
    length = (size_t)(end - start);
    if (length >= value_size)
        length = value_size - 1U;
    memcpy(value, start, length);
    value[length] = '\0';
    return value[0] != '\0';
}

static bool ses_component_has_flags(
    const struct ses_parser_component_element *element)
{
    return element->fail || element->off ||
           element->overtemperature_failure ||
           element->temperature_warning || element->ac_failure ||
           element->dc_failure || element->dc_overvoltage ||
           element->dc_undervoltage || element->dc_overcurrent ||
           element->warning_over || element->warning_under ||
           element->critical_over || element->critical_under ||
           element->connector_overcurrent;
}

static void append_ses_component_flags(
    const struct ses_parser_component_element *element,
    char *buffer, size_t capacity)
{
    size_t used = strlen(buffer);

#define APPEND_COMPONENT_FLAG(field, text)                                    \
    do {                                                                       \
        if (element->field)                                                    \
            append_text(buffer, capacity, &used, "%s%s",                      \
                        used ? ", " : "", text);                              \
    } while (0)
    APPEND_COMPONENT_FLAG(fail, "failure");
    APPEND_COMPONENT_FLAG(off, "off");
    APPEND_COMPONENT_FLAG(overtemperature_failure, "over-temperature");
    APPEND_COMPONENT_FLAG(temperature_warning, "temperature warning");
    APPEND_COMPONENT_FLAG(ac_failure, "AC failure");
    APPEND_COMPONENT_FLAG(dc_failure, "DC failure");
    APPEND_COMPONENT_FLAG(dc_overvoltage, "DC over-voltage");
    APPEND_COMPONENT_FLAG(dc_undervoltage, "DC under-voltage");
    APPEND_COMPONENT_FLAG(dc_overcurrent, "DC over-current");
    APPEND_COMPONENT_FLAG(warning_over, "high warning");
    APPEND_COMPONENT_FLAG(warning_under, "low warning");
    APPEND_COMPONENT_FLAG(critical_over, "high critical");
    APPEND_COMPONENT_FLAG(critical_under, "low critical");
    APPEND_COMPONENT_FLAG(connector_overcurrent, "connector over-current");
#undef APPEND_COMPONENT_FLAG
}

static void append_faulty_temperature_sensors(char *buffer, size_t capacity)
{
    size_t used = strlen(buffer);

    for (size_t i = 0;
         i < enclosure_health.ses.temperature_element_count; i++) {
        const struct ses_parser_temperature_element *sensor =
            &enclosure_health.ses.temperature_elements[i];
        const char *temperature = sensor->temperature_valid ? "" :
                                                               "unavailable";

        if (!sensor->installed || (!sensor->is_fault &&
                                   !sensor->ot_warning &&
                                   !sensor->ot_failure &&
                                   !sensor->ut_warning &&
                                   !sensor->ut_failure))
            continue;
        append_text(buffer, capacity, &used,
                    "\nTemperature sensor: %s; status %s; "
                    "temperature %s",
                    sensor->name, sensor->status_name, temperature);
        if (sensor->temperature_valid)
            append_text(buffer, capacity, &used, "%dC",
                        sensor->temperature_celsius);
        if (sensor->ot_warning)
            append_text(buffer, capacity, &used, "; over-temp warning");
        if (sensor->ot_failure)
            append_text(buffer, capacity, &used, "; over-temp failure");
        if (sensor->ut_warning)
            append_text(buffer, capacity, &used, "; under-temp warning");
        if (sensor->ut_failure)
            append_text(buffer, capacity, &used, "; under-temp failure");
    }
}

static void append_faulty_ses_components(char *buffer, size_t capacity)
{
    size_t used = strlen(buffer);

    for (size_t i = 0;
         i < enclosure_health.ses.component_element_count; i++) {
        const struct ses_parser_component_element *element =
            &enclosure_health.ses.component_elements[i];
        char flags[256] = "";

        if (!element->installed ||
            (!element->is_fault && !ses_component_has_flags(element)))
            continue;
        append_ses_component_flags(element, flags, sizeof(flags));
        append_text(buffer, capacity, &used,
                    "\nSES component: %s; status %s%s%s",
                    element->name, element->status_name,
                    flags[0] ? "; " : "", flags);
    }
}

static bool valid_mail_header_value(const char *value)
{
    return value[0] && !strchr(value, '\r') && !strchr(value, '\n');
}

static int build_mail_arguments(char *storage, size_t storage_size,
                                char **arguments, size_t argument_capacity)
{
    char *save = NULL;
    char *recipient;
    int count = 3;

    if (snprintf(storage, storage_size, "%s", notifications.mail_to) >=
        (int)storage_size)
        return -1;
    arguments[0] = notifications.sendmail_path;
    arguments[1] = "-i";
    arguments[2] = "--";
    recipient = strtok_r(storage, ",", &save);
    while (recipient) {
        trim(recipient);
        if (!recipient[0] || strpbrk(recipient, "\r\n\t ") ||
            (size_t)count + 1 >= argument_capacity)
            return -1;
        arguments[count++] = recipient;
        recipient = strtok_r(NULL, ",", &save);
    }
    if (count == 3)
        return -1;
    arguments[count] = NULL;
    return count;
}

static bool submit_mail(const char *subject, const char *body)
{
    int descriptors[2];
    pid_t child;
    int status;
    pid_t waited;
    char *payload;
    size_t payload_size;
    size_t payload_length;
    size_t offset = 0;
    time_t deadline;
    bool wrote = true;
    char recipient_storage[sizeof(notifications.mail_to)];
    char *mail_arguments[67];

    if (!valid_mail_header_value(notifications.mail_to) ||
        !valid_mail_header_value(subject)) {
        syslog(LOG_ERR, "Refusing mail with an invalid header value");
        return false;
    }
    if (build_mail_arguments(recipient_storage, sizeof(recipient_storage),
                             mail_arguments,
                             sizeof(mail_arguments) /
                                 sizeof(mail_arguments[0])) < 0) {
        syslog(LOG_ERR, "mail_to must contain comma-separated addresses "
               "without display names");
        return false;
    }
    payload_size = strlen(notifications.mail_to) + strlen(subject) +
                   strlen(body) + 256;
    payload = malloc(payload_size);
    if (!payload) {
        syslog(LOG_ERR, "Cannot allocate mail payload");
        return false;
    }
    if (snprintf(payload, payload_size,
                 "To: %s\r\n"
                 "Subject: %s\r\n"
                 "Auto-Submitted: auto-generated\r\n"
                 "X-Enclosure-Monitor: daemon\r\n"
                 "MIME-Version: 1.0\r\n"
                 "Content-Type: text/plain; charset=UTF-8\r\n"
                 "\r\n%s",
                 notifications.mail_to, subject, body) >=
        (int)payload_size) {
        free(payload);
        return false;
    }
    payload_length = strlen(payload);
    if (pipe(descriptors) != 0) {
        syslog(LOG_ERR, "Cannot create mail pipe: %s", strerror(errno));
        free(payload);
        return false;
    }
    child = fork();
    if (child < 0) {
        syslog(LOG_ERR, "Cannot start mail transport: %s", strerror(errno));
        close(descriptors[0]);
        close(descriptors[1]);
        free(payload);
        return false;
    }
    if (child == 0) {
        setpgid(0, 0);
        if (dup2(descriptors[0], STDIN_FILENO) < 0)
            _exit(126);
        close(descriptors[0]);
        close(descriptors[1]);
        execv(notifications.sendmail_path, mail_arguments);
        _exit(127);
    }
    setpgid(child, child);
    close(descriptors[0]);
    {
        int flags = fcntl(descriptors[1], F_GETFL);

        if (flags < 0 ||
            fcntl(descriptors[1], F_SETFL, flags | O_NONBLOCK) < 0)
            wrote = false;
    }
    deadline = time(NULL) + notifications.mail_timeout;
    while (wrote && offset < payload_length && !stop_requested &&
           time(NULL) < deadline) {
        struct pollfd output = {
            .fd = descriptors[1],
            .events = POLLOUT
        };
        int result = poll(&output, 1, 200);

        if (result < 0) {
            if (errno == EINTR)
                continue;
            wrote = false;
        } else if (result > 0 && (output.revents & POLLOUT)) {
            ssize_t count = write(descriptors[1], payload + offset,
                                  payload_length - offset);

            if (count > 0)
                offset += (size_t)count;
            else if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
                wrote = false;
        } else if (result > 0 &&
                   (output.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            wrote = false;
        }
    }
    if (offset < payload_length)
        wrote = false;
    close(descriptors[1]);
    free(payload);

    do {
        waited = waitpid(child, &status, WNOHANG);
        if (waited == 0 && !stop_requested && time(NULL) < deadline)
            poll(NULL, 0, 100);
    } while (waited == 0 && !stop_requested && time(NULL) < deadline);
    if (waited == 0) {
        time_t terminate_deadline;

        if (kill(-child, SIGTERM) != 0)
            kill(child, SIGTERM);
        terminate_deadline = time(NULL) + 2;
        do {
            waited = waitpid(child, &status, WNOHANG);
            if (waited == 0 && time(NULL) < terminate_deadline)
                poll(NULL, 0, 100);
        } while (waited == 0 && time(NULL) < terminate_deadline);
        if (waited == 0) {
            if (kill(-child, SIGKILL) != 0)
                kill(child, SIGKILL);
            do {
                waited = waitpid(child, &status, 0);
            } while (waited < 0 && errno == EINTR);
        }
    }
    if (!wrote || waited < 0 || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0) {
        if (waited >= 0 && WIFEXITED(status))
            syslog(LOG_ERR, "Mail transport failed with exit status %d",
                   WEXITSTATUS(status));
        else
            syslog(LOG_ERR, "Mail transport terminated abnormally");
        return false;
    }
    return true;
}

static bool severity_notifications_enabled(enum severity severity)
{
    if (severity == SEV_WARN)
        return notifications.notify_warning;
    if (severity == SEV_CRIT)
        return notifications.notify_critical;
    if (severity == SEV_UNKNOWN)
        return notifications.notify_unknown;
    return false;
}

static uint64_t fingerprint_text(const char *value)
{
    uint64_t hash = UINT64_C(1469598103934665603);

    while (*value) {
        hash ^= (unsigned char)*value++;
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t enclosure_fault_fingerprint(void)
{
    char condition[4096];
    size_t used = 0;

    append_text(condition, sizeof(condition), &used, "faults=%d",
                enclosure_health.fault_count);
    for (size_t i = 0;
         i < enclosure_health.ses.temperature_element_count; i++) {
        const struct ses_parser_temperature_element *sensor =
            &enclosure_health.ses.temperature_elements[i];

        if (!sensor->installed || (!sensor->is_fault &&
                                   !sensor->ot_warning &&
                                   !sensor->ot_failure &&
                                   !sensor->ut_warning &&
                                   !sensor->ut_failure))
            continue;
        append_text(condition, sizeof(condition), &used,
                    "|temperature:%s:%s:%d:%d:%d:%d:%d",
                    sensor->name, sensor->status_name, sensor->is_fault,
                    sensor->ot_warning, sensor->ot_failure,
                    sensor->ut_warning, sensor->ut_failure);
    }
    for (size_t i = 0;
         i < enclosure_health.ses.component_element_count; i++) {
        const struct ses_parser_component_element *element =
            &enclosure_health.ses.component_elements[i];
        char flags[256] = "";

        if (!element->installed ||
            (!element->is_fault && !ses_component_has_flags(element)))
            continue;
        append_ses_component_flags(element, flags, sizeof(flags));
        append_text(condition, sizeof(condition), &used,
                    "|component:%s:%s:%s", element->name,
                    element->status_name, flags);
    }
    return fingerprint_text(condition);
}

static bool add_alert(struct alert *alerts, int capacity, int *count,
                      const char *id, const char *source,
                      enum severity severity,
                      bool enabled, uint64_t fingerprint,
                      const char *summary, const char *detail)
{
    struct alert *alert;

    if (*count >= capacity)
        return false;
    alert = &alerts[(*count)++];
    snprintf(alert->id, sizeof(alert->id), "%s", id);
    snprintf(alert->source, sizeof(alert->source), "%s", source);
    alert->severity = severity;
    alert->enabled = enabled;
    alert->fingerprint = fingerprint;
    snprintf(alert->summary, sizeof(alert->summary), "%s", summary);
    snprintf(alert->detail, sizeof(alert->detail), "%s", detail);
    return true;
}

static void collect_daemon_alerts(const char *enclosure_path,
                                  const struct slot *slots, int slot_count,
                                  struct alert *alerts, int capacity,
                                  int *alert_count)
{
    for (int i = 0; i < slot_count; i++) {
        const struct slot *slot = &slots[i];
        char identity[FIELD_LEN];
        char id[256];
        char summary[256];
        char detail[1024];
        char metrics[512];

        if (slot->wwn[0])
            snprintf(identity, sizeof(identity), "%s", slot->wwn);
        else if (slot->serial[0])
            snprintf(identity, sizeof(identity), "%s", slot->serial);
        else
            snprintf(identity, sizeof(identity), "%s:bay-%d",
                     enclosure_path, slot->ses_slot + 1);

        if (slot->severity == SEV_WARN || slot->severity == SEV_CRIT ||
            slot->severity == SEV_UNKNOWN) {
            snprintf(id, sizeof(id), "drive:%s", identity);
            snprintf(summary, sizeof(summary), "Bay %02d %s is %s",
                     slot->ses_slot + 1,
                     slot->device[0] ? slot->device : "drive",
                     severity_name(slot->severity));
            snprintf(detail, sizeof(detail),
                     "Enclosure: %s\n"
                     "Model/serial: %s / %s\n"
                     "Interface/firmware: %s / %s\n"
                     "SMART: %s; SES: %s; temperature: %ldC\n"
                     "Reallocated: %ld; pending: %ld; uncorrectable: %ld\n"
                     "ZFS pool/vdev/state: %s / %s / %s; R/W/C: %ld/%ld/%ld",
                     enclosure_path, slot->model, slot->serial,
                     slot->interface, slot->firmware, slot->smart_health,
                     slot->enclosure_status, slot->temperature,
                     slot->reallocated, slot->pending, slot->uncorrectable,
                     slot->zfs_pool[0] ? slot->zfs_pool : "not found",
                     slot->zfs_vdev[0] ? slot->zfs_vdev : "not found",
                     slot->zfs_state[0] ? slot->zfs_state : "unavailable",
                     slot->zfs_read, slot->zfs_write, slot->zfs_checksum);
            snprintf(metrics, sizeof(metrics),
                     "%d|%s|%s|%ld|%ld|%ld|%ld|%ld|%ld|%ld|%ld|%ld|%ld|%s",
                     slot->severity, slot->smart_health,
                     slot->enclosure_status, slot->reallocated,
                     slot->pending, slot->uncorrectable, slot->crc_errors,
                     slot->sas_non_medium_errors, slot->sas_invalid_dwords,
                     slot->sas_disparity_errors, slot->zfs_read,
                     slot->zfs_write, slot->zfs_checksum,
                     slot->zfs_state);
            if (!add_alert(alerts, capacity, alert_count, id, enclosure_path,
                           slot->severity,
                           severity_notifications_enabled(slot->severity),
                           fingerprint_text(metrics),
                           summary, detail))
                return;
        }
        if (slot->firmware_mismatch) {
            snprintf(id, sizeof(id), "firmware:%s", identity);
            snprintf(summary, sizeof(summary),
                     "Bay %02d %s has a firmware mismatch",
                     slot->ses_slot + 1,
                     slot->device[0] ? slot->device : "drive");
            snprintf(detail, sizeof(detail),
                     "Enclosure: %s\nModel: %s\nSerial: %s\nFirmware: %s\n"
                     "The revision differs from the majority for this model.",
                     enclosure_path, slot->model, slot->serial,
                     slot->firmware);
            if (!add_alert(alerts, capacity, alert_count, id, enclosure_path,
                           SEV_WARN,
                           notifications.notify_firmware_mismatch,
                           fingerprint_text(slot->firmware),
                           summary, detail))
                return;
        }
        if (slot->self_test_history[0] &&
            (strcasestr(slot->self_test_history, "fail") ||
             strcasestr(slot->self_test_history, "error"))) {
            snprintf(id, sizeof(id), "selftest:%s", identity);
            snprintf(summary, sizeof(summary),
                     "Bay %02d %s has a failed self-test",
                     slot->ses_slot + 1, slot->device);
            snprintf(detail, sizeof(detail),
                     "Enclosure: %s\nModel/serial: %s / %s\n"
                     "Self-test history: %s",
                     enclosure_path, slot->model, slot->serial,
                     slot->self_test_history);
            if (!add_alert(alerts, capacity, alert_count, id, enclosure_path,
                           SEV_WARN, notifications.notify_warning,
                           fingerprint_text(slot->self_test_history),
                           summary, detail))
                return;
        }
    }
    if (enclosure_health.fault_count > 0) {
        char id[256];
        char summary[256];
        char detail[1024];

        snprintf(id, sizeof(id), "enclosure:%s", enclosure_path);
        snprintf(summary, sizeof(summary),
                 "%.80s %.80s enclosure reports %d component fault%s",
                 enclosure_health.vendor, enclosure_health.product,
                 enclosure_health.fault_count,
                 enclosure_health.fault_count == 1 ? "" : "s");
        snprintf(detail, sizeof(detail),
                 "Enclosure: %s\nFirmware: %s\n"
                 "PSUs healthy: %d/%d\nFans healthy: %d/%d\n"
                 "Temperature sensors healthy: %d/%d; maximum: %dC\n"
                 "Voltage sensors healthy: %d/%d\n"
                 "Current sensors healthy: %d/%d",
                 enclosure_path, enclosure_health.firmware,
                 enclosure_health.psu_ok, enclosure_health.psu_total,
                 enclosure_health.fan_ok, enclosure_health.fan_total,
                 enclosure_health.temperature_ok,
                 enclosure_health.temperature_total,
                 enclosure_health.temperature_max,
                 enclosure_health.voltage_ok,
                 enclosure_health.voltage_total,
                 enclosure_health.current_ok,
                 enclosure_health.current_total);
        append_faulty_temperature_sensors(detail, sizeof(detail));
        append_faulty_ses_components(detail, sizeof(detail));
        add_alert(alerts, capacity, alert_count, id, enclosure_path, SEV_CRIT,
                  notifications.notify_enclosure_fault,
                  enclosure_fault_fingerprint(), summary, detail);
    }
    if ((notifications.expected_hba_pcie_width > 0 &&
         enclosure_health.hba_pcie_current_width > 0 &&
         enclosure_health.hba_pcie_current_width <
             notifications.expected_hba_pcie_width) ||
        enclosure_health.hba_resets > 0 ||
        enclosure_health.hba_aer_correctable > 0 ||
        enclosure_health.hba_aer_nonfatal > 0 ||
        enclosure_health.hba_aer_fatal > 0) {
        char id[256];
        char summary[256];
        char detail[1024];
        char expected_width[32];

        snprintf(id, sizeof(id), "hba:%s",
                 enclosure_health.hba_pci_address[0] ?
                     enclosure_health.hba_pci_address : enclosure_path);
        snprintf(summary, sizeof(summary),
                 "HBA %s reports a link or controller condition",
                 enclosure_health.hba_model[0] ?
                     enclosure_health.hba_model : "controller");
        if (notifications.expected_hba_pcie_width > 0)
            snprintf(expected_width, sizeof(expected_width), "x%ld",
                     notifications.expected_hba_pcie_width);
        else
            snprintf(expected_width, sizeof(expected_width), "not configured");
        snprintf(detail, sizeof(detail),
                 "PCI address: %s\nPCIe link: %s x%ld; expected width: "
                 "%s\nResets: %ld; recovery: %ld\nPCIe AER C/N/F: "
                 "%ld/%ld/%ld",
                 enclosure_health.hba_pci_address,
                 enclosure_health.hba_pcie_current_speed,
                 enclosure_health.hba_pcie_current_width,
                 expected_width,
                 enclosure_health.hba_resets, enclosure_health.hba_recovery,
                 enclosure_health.hba_aer_correctable,
                 enclosure_health.hba_aer_nonfatal,
                 enclosure_health.hba_aer_fatal);
        add_alert(alerts, capacity, alert_count, id, enclosure_path, SEV_WARN,
                  notifications.notify_hba_fault, fingerprint_text(detail),
                  summary, detail);
    }
}

static int find_alert_state(const struct alert_state *states, int count,
                            const char *id)
{
    for (int i = 0; i < count; i++) {
        if (!strcmp(states[i].id, id))
            return i;
    }
    return -1;
}

static int find_alert(const struct alert *alerts, int count, const char *id)
{
    for (int i = 0; i < count; i++) {
        if (!strcmp(alerts[i].id, id))
            return i;
    }
    return -1;
}

static bool state_notification_enabled(const struct alert_state *state)
{
    if (!strncmp(state->id, "drive:", 6) ||
        !strncmp(state->id, "scan:", 5))
        return severity_notifications_enabled(state->severity);
    if (!strncmp(state->id, "firmware:", 9))
        return notifications.notify_firmware_mismatch;
    if (!strncmp(state->id, "enclosure:", 10))
        return notifications.notify_enclosure_fault;
    if (!strncmp(state->id, "hba:", 4))
        return notifications.notify_hba_fault;
    return false;
}

static bool encode_state_field(const char *input, char *output,
                               size_t output_size)
{
    size_t used = 0;

    for (; *input; input++) {
        const char *replacement = NULL;

        if (*input == '\\')
            replacement = "\\\\";
        else if (*input == '\n')
            replacement = "\\n";
        else if (*input == '\r')
            replacement = "\\r";
        else if (*input == '\t')
            replacement = "\\t";
        if (replacement) {
            if (used + 2 >= output_size)
                return false;
            output[used++] = replacement[0];
            output[used++] = replacement[1];
        } else {
            if (used + 1 >= output_size)
                return false;
            output[used++] = *input;
        }
    }
    output[used] = '\0';
    return true;
}

static void decode_state_field(const char *input, char *output,
                               size_t output_size)
{
    size_t used = 0;

    while (*input && used + 1 < output_size) {
        if (*input == '\\' && input[1]) {
            input++;
            if (*input == 'n')
                output[used++] = '\n';
            else if (*input == 'r')
                output[used++] = '\r';
            else if (*input == 't')
                output[used++] = '\t';
            else
                output[used++] = *input;
            input++;
            continue;
        }
        output[used++] = *input++;
    }
    output[used] = '\0';
}

static int load_alert_state(struct alert_state *states, int capacity)
{
    FILE *file = fopen(notifications.state_file, "r");
    char line[4096];
    int count = 0;

    if (!file)
        return errno == ENOENT ? 0 : -1;
    while (count < capacity && fgets(line, sizeof(line), file)) {
        char *save = NULL;
        char *id;
        char *source;
        char *severity;
        char *last_sent;
        char *fingerprint;
        char *summary;
        char *detail;
        long severity_number;
        long timestamp;

        trim(line);
        id = strtok_r(line, "\t", &save);
        source = strtok_r(NULL, "\t", &save);
        severity = strtok_r(NULL, "\t", &save);
        last_sent = strtok_r(NULL, "\t", &save);
        fingerprint = strtok_r(NULL, "\t", &save);
        summary = strtok_r(NULL, "\t", &save);
        detail = strtok_r(NULL, "\t", &save);
        if (!summary) {
            summary = fingerprint;
            fingerprint = NULL;
        }
        if (!id || !source || !severity || !last_sent || !summary)
            continue;
        severity_number = strtol(severity, NULL, 10);
        timestamp = strtol(last_sent, NULL, 10);
        if (severity_number < SEV_EMPTY || severity_number > SEV_UNKNOWN)
            continue;
        snprintf(states[count].id, sizeof(states[count].id), "%s", id);
        snprintf(states[count].source, sizeof(states[count].source), "%s",
                 source);
        states[count].severity = (enum severity)severity_number;
        states[count].last_sent = (time_t)timestamp;
        states[count].fingerprint =
            fingerprint ? strtoull(fingerprint, NULL, 16) : 0;
        snprintf(states[count].summary, sizeof(states[count].summary), "%s",
                 summary);
        if (detail)
            decode_state_field(detail, states[count].detail,
                               sizeof(states[count].detail));
        count++;
    }
    fclose(file);
    return count;
}

static bool save_alert_state(const struct alert *alerts, int alert_count,
                             const struct alert_state *previous,
                             int previous_count, const bool *notified,
                             time_t now,
                             char failed_sources[][256], int failed_count)
{
    char temporary[PATH_MAX];
    int descriptor;
    FILE *file;

    if (snprintf(temporary, sizeof(temporary), "%s.tmp.%ld",
                 notifications.state_file, (long)getpid()) >=
        (int)sizeof(temporary)) {
        errno = ENAMETOOLONG;
        return false;
    }
    descriptor = open(temporary, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (descriptor < 0)
        return false;
    file = fdopen(descriptor, "w");
    if (!file) {
        close(descriptor);
        unlink(temporary);
        return false;
    }
    for (int i = 0; i < alert_count; i++) {
        int old = find_alert_state(previous, previous_count, alerts[i].id);
        time_t last_sent = now;
        char detail[sizeof(alerts[i].detail) * 2];

        if (!alerts[i].enabled)
            continue;
        if (!notified[i] && old >= 0)
            last_sent = previous[old].last_sent;
        if (!encode_state_field(alerts[i].detail, detail, sizeof(detail))) {
            fclose(file);
            unlink(temporary);
            errno = EOVERFLOW;
            return false;
        }
        fprintf(file, "%s\t%s\t%d\t%ld\t%016" PRIx64 "\t%s\t%s\n",
                alerts[i].id,
                alerts[i].source,
                alerts[i].severity, (long)last_sent, alerts[i].fingerprint,
                alerts[i].summary, detail);
    }
    for (int i = 0; i < previous_count; i++) {
        bool source_failed = false;

        if (find_alert(alerts, alert_count, previous[i].id) >= 0)
            continue;
        for (int j = 0; j < failed_count; j++) {
            if (!strcmp(previous[i].source, failed_sources[j])) {
                source_failed = true;
                break;
            }
        }
        if (source_failed) {
            char detail[sizeof(previous[i].detail) * 2];

            if (!encode_state_field(previous[i].detail, detail,
                                    sizeof(detail))) {
                fclose(file);
                unlink(temporary);
                errno = EOVERFLOW;
                return false;
            }
            fprintf(file, "%s\t%s\t%d\t%ld\t%016" PRIx64 "\t%s\t%s\n",
                    previous[i].id, previous[i].source, previous[i].severity,
                    (long)previous[i].last_sent, previous[i].fingerprint,
                    previous[i].summary, detail);
        }
    }
    if (fclose(file) != 0 ||
        rename(temporary, notifications.state_file) != 0) {
        unlink(temporary);
        return false;
    }
    return true;
}

static bool process_daemon_alerts(const struct alert *alerts, int alert_count,
                                  char failed_sources[][256],
                                  int failed_count)
{
    struct alert_state *previous;
    bool *notify_current;
    int previous_count;
    int event_count = 0;
    time_t now = time(NULL);
    char body[MAIL_BODY_SIZE];
    char subject[512];
    char hostname[256] = "unknown-host";
    size_t used = 0;
    int omitted = 0;

    previous = calloc((size_t)MAX_ALERTS, sizeof(*previous));
    notify_current = calloc((size_t)alert_count, sizeof(*notify_current));
    if (!previous || (!notify_current && alert_count > 0)) {
        free(previous);
        free(notify_current);
        syslog(LOG_ERR, "Cannot allocate daemon alert state");
        return false;
    }
    previous_count = load_alert_state(previous, MAX_ALERTS);
    if (previous_count < 0) {
        syslog(LOG_ERR, "Cannot read alert state %s: %s",
               notifications.state_file, strerror(errno));
        free(previous);
        free(notify_current);
        return false;
    }

    gethostname(hostname, sizeof(hostname));
    hostname[sizeof(hostname) - 1] = '\0';
    append_text(body, sizeof(body), &used,
                "enclosure-monitor alert report for %s\n\n", hostname);
    for (int i = 0; i < alert_count; i++) {
        int old = find_alert_state(previous, previous_count, alerts[i].id);
        const char *kind = NULL;

        if (!alerts[i].enabled) {
            if (old >= 0 &&
                previous[old].severity != alerts[i].severity &&
                state_notification_enabled(&previous[old])) {
                char block[768];
                int length;

                event_count++;
                length = snprintf(
                    block, sizeof(block),
                    "[CLEARED] %s\n"
                    "Previous severity: %s\n"
                    "Current severity: %s (notifications disabled)\n\n",
                    previous[old].summary,
                    severity_name(previous[old].severity),
                    severity_name(alerts[i].severity));
                if (length < 0 || (size_t)length >= sizeof(block) ||
                    used + (size_t)length + 128 >= sizeof(body))
                    omitted++;
                else
                    append_text(body, sizeof(body), &used, "%s", block);
            }
            continue;
        }
        {
            enum em_alert_transition transition =
                em_classify_alert_transition(
                    old >= 0,
                    old >= 0 ? previous[old].severity : 0,
                    old >= 0 ? previous[old].fingerprint : 0,
                    old >= 0 ? previous[old].last_sent : 0,
                    alerts[i].severity, alerts[i].fingerprint, now,
                    notifications.reminder_interval);

            kind = em_alert_transition_name(transition);
            if (transition == EM_ALERT_SEVERITY_CHANGED ||
                transition == EM_ALERT_CONDITION_CHANGED) {
                char block[3072];
                const char *previous_detail =
                    previous[old].detail[0] ? previous[old].detail :
                    "Details were not retained by the previous version.";
                int length;

                notify_current[i] = true;
                event_count++;
                length = snprintf(
                    block, sizeof(block),
                    "[%s] %s\n"
                    "\nPrevious status:\n"
                    "Severity: %s\n"
                    "%s\n"
                    "\nCurrent status:\n"
                    "Severity: %s\n"
                    "%s\n\n",
                    kind, alerts[i].summary,
                    severity_name(previous[old].severity), previous_detail,
                    severity_name(alerts[i].severity), alerts[i].detail);
                if (length < 0 || (size_t)length >= sizeof(block) ||
                    used + (size_t)length + 128 >= sizeof(body))
                    omitted++;
                else
                    append_text(body, sizeof(body), &used, "%s", block);
                continue;
            }
        }
        if (!kind)
            continue;
        notify_current[i] = true;
        event_count++;
        {
            char block[1536];
            int length = snprintf(block, sizeof(block),
                                  "[%s] %s\nSeverity: %s\n%s\n\n",
                                  kind, alerts[i].summary,
                                  severity_name(alerts[i].severity),
                                  alerts[i].detail);

            if (length < 0 || (size_t)length >= sizeof(block) ||
                used + (size_t)length + 128 >= sizeof(body))
                omitted++;
            else
                append_text(body, sizeof(body), &used, "%s", block);
        }
    }
    for (int i = 0; i < previous_count; i++) {
        bool source_failed = false;

        if (find_alert(alerts, alert_count, previous[i].id) >= 0)
            continue;
        for (int j = 0; j < failed_count; j++) {
            if (!strcmp(previous[i].source, failed_sources[j])) {
                source_failed = true;
                break;
            }
        }
        if (source_failed)
            continue;
        if (!state_notification_enabled(&previous[i]))
            continue;
        event_count++;
        {
            char block[768];
            int length = snprintf(
                block, sizeof(block),
                "[RECOVERED] %s\n"
                "Previous severity: %s\n"
                "The condition is no longer detected.\n\n",
                previous[i].summary, severity_name(previous[i].severity));

            if (length < 0 || (size_t)length >= sizeof(block) ||
                used + (size_t)length + 128 >= sizeof(body))
                omitted++;
            else
                append_text(body, sizeof(body), &used, "%s", block);
        }
    }
    if (omitted > 0)
        append_text(body, sizeof(body), &used,
                    "%d additional event detail%s omitted because the "
                    "message reached its size limit.\n",
                    omitted, omitted == 1 ? " was" : "s were");
    if (event_count > 0) {
        snprintf(subject, sizeof(subject),
                 "[enclosure-monitor] %d health event%s on %s",
                 event_count, event_count == 1 ? "" : "s", hostname);
        if (!submit_mail(subject, body)) {
            free(previous);
            free(notify_current);
            return false;
        }
        syslog(LOG_NOTICE, "Sent %d enclosure health notification%s",
               event_count, event_count == 1 ? "" : "s");
    }
    if (!save_alert_state(alerts, alert_count, previous, previous_count,
                          notify_current, now, failed_sources, failed_count)) {
        syslog(LOG_ERR, "Cannot save alert state %s: %s",
               notifications.state_file, strerror(errno));
        free(previous);
        free(notify_current);
        return false;
    }
    free(previous);
    free(notify_current);
    return true;
}

struct selftest_schedule_state {
    char serial[FIELD_LEN];
    time_t last_short;
    time_t last_long;
    uint64_t history_fingerprint;
};

static int load_selftest_state(struct selftest_schedule_state *states,
                               int capacity)
{
    FILE *file = fopen(SELFTEST_STATE_FILE, "r");
    char line[512];
    int count = 0;

    if (!file)
        return errno == ENOENT ? 0 : -1;
    while (count < capacity && fgets(line, sizeof(line), file)) {
        long last_short;
        long last_long;
        char serial[FIELD_LEN];

        unsigned long long history_fingerprint = 0;
        int fields = sscanf(line, "%127[^\t]\t%ld\t%ld\t%llx",
                            serial, &last_short, &last_long,
                            &history_fingerprint);

        if (fields < 3)
            continue;
        snprintf(states[count].serial, sizeof(states[count].serial), "%s",
                 serial);
        states[count].last_short = (time_t)last_short;
        states[count].last_long = (time_t)last_long;
        states[count].history_fingerprint =
            fields >= 4 ? (uint64_t)history_fingerprint : 0;
        count++;
    }
    fclose(file);
    return count;
}

static bool save_selftest_state(const struct selftest_schedule_state *states,
                                int count)
{
    char temporary[PATH_MAX];
    int descriptor;
    FILE *file;

    if (snprintf(temporary, sizeof(temporary), "%s.tmp.%ld",
                 SELFTEST_STATE_FILE, (long)getpid()) >=
        (int)sizeof(temporary))
        return false;
    descriptor = open(temporary, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (descriptor < 0)
        return false;
    file = fdopen(descriptor, "w");
    if (!file) {
        close(descriptor);
        unlink(temporary);
        return false;
    }
    for (int i = 0; i < count; i++)
        fprintf(file, "%s\t%ld\t%ld\t%016" PRIx64 "\n", states[i].serial,
                (long)states[i].last_short, (long)states[i].last_long,
                states[i].history_fingerprint);
    if (fclose(file) != 0 || rename(temporary, SELFTEST_STATE_FILE) != 0) {
        unlink(temporary);
        return false;
    }
    return true;
}

static void schedule_self_tests(const struct slot *slots, int count)
{
    struct selftest_schedule_state states[MAX_SLOTS * 16];
    int state_count;
    time_t now = time(NULL);
    struct tm local;
    char completion_body[MAIL_BODY_SIZE] = "";
    size_t completion_used = 0;
    int completions = 0;
    int completion_states[MAX_SLOTS];
    uint64_t completion_fingerprints[MAX_SLOTS];
    bool schedule_enabled =
        notifications.short_test_interval_days > 0 ||
        notifications.long_test_interval_days > 0;
    bool schedule_window;
    bool changed = false;

    if (!schedule_enabled && !notifications.notify_self_test)
        return;
    localtime_r(&now, &local);
    schedule_window = schedule_enabled &&
                      local.tm_hour == notifications.self_test_hour;
    state_count = load_selftest_state(
        states, (int)(sizeof(states) / sizeof(states[0])));
    if (state_count < 0) {
        syslog(LOG_ERR, "Cannot read self-test schedule state: %s",
               strerror(errno));
        return;
    }
    for (int i = 0; i < count; i++) {
        int state = -1;
        bool run_long;
        bool run_short;
        uint64_t history_fingerprint;

        if (!slots[i].device[0] || !slots[i].serial[0])
            continue;
        for (int j = 0; j < state_count; j++) {
            if (!strcmp(states[j].serial, slots[i].serial)) {
                state = j;
                break;
            }
        }
        if (state < 0) {
            if (state_count >= (int)(sizeof(states) / sizeof(states[0])))
                return;
            state = state_count++;
            memset(&states[state], 0, sizeof(states[state]));
            snprintf(states[state].serial, sizeof(states[state].serial),
                     "%s", slots[i].serial);
            changed = true;
        }
        history_fingerprint = slots[i].self_test_history[0] ?
            fingerprint_text(slots[i].self_test_history) : 0;
        if (states[state].history_fingerprint != 0 &&
            history_fingerprint != 0 &&
            states[state].history_fingerprint != history_fingerprint &&
            !strcasestr(slots[i].smart_test, "progress") &&
            notifications.notify_self_test) {
            append_text(completion_body, sizeof(completion_body),
                        &completion_used,
                        "Bay %02d %s (%s): %s\n",
                        slots[i].ses_slot + 1, slots[i].device,
                        slots[i].serial, slots[i].self_test_history);
            completion_states[completions] = state;
            completion_fingerprints[completions] = history_fingerprint;
            completions++;
        } else if (states[state].history_fingerprint !=
                   history_fingerprint) {
            states[state].history_fingerprint = history_fingerprint;
            changed = true;
        }
        if (!schedule_window || slots[i].severity != SEV_OK ||
            strcasestr(slots[i].smart_test, "progress"))
            continue;
        run_long = notifications.long_test_interval_days > 0 &&
                   now - states[state].last_long >=
                       notifications.long_test_interval_days * 86400;
        run_short = notifications.short_test_interval_days > 0 &&
                    now - states[state].last_short >=
                        notifications.short_test_interval_days * 86400;
        if (!run_long && !run_short)
            continue;
        if (run_smart_test(&slots[i], run_long)) {
            if (run_long)
                states[state].last_long = now;
            else
                states[state].last_short = now;
            changed = true;
            syslog(LOG_NOTICE, "Scheduled %s SMART test on Bay %02d %s",
                   run_long ? "long" : "short",
                   slots[i].ses_slot + 1, slots[i].device);
        } else {
            syslog(LOG_ERR, "Scheduled SMART test failed on Bay %02d %s: %s",
                   slots[i].ses_slot + 1, slots[i].device, runtime_warning);
        }
        break;
    }
    if (changed && !save_selftest_state(states, state_count))
        syslog(LOG_ERR, "Cannot save self-test schedule state: %s",
               strerror(errno));
    if (completions > 0) {
        char hostname[256] = "unknown-host";
        char subject[512];

        gethostname(hostname, sizeof(hostname));
        hostname[sizeof(hostname) - 1] = '\0';
        snprintf(subject, sizeof(subject),
                 "[enclosure-monitor] %d SMART self-test completion%s on %s",
                 completions, completions == 1 ? "" : "s", hostname);
        if (!submit_mail(subject, completion_body))
            return;
        for (int i = 0; i < completions; i++)
            states[completion_states[i]].history_fingerprint =
                completion_fingerprints[i];
        if (!save_selftest_state(states, state_count))
            syslog(LOG_ERR, "Cannot save self-test completion state: %s",
                   strerror(errno));
    }
}

static int run_daemon(char enclosure_paths[][PATH_MAX], int enclosure_count,
                      int interval, const char *config_path,
                      bool interval_overridden, bool auto_discover)
{
    int capacity = MAX_ALERTS;
    struct alert *alerts = calloc((size_t)capacity, sizeof(*alerts));
    struct slot slots[MAX_SLOTS];
    struct daemon_support_watchdog watchdog;
    int lock_fd;
    int uevent_fd;
    bool rediscover = false;

    if (!alerts) {
        syslog(LOG_ERR, "Cannot allocate daemon alert collection");
        return EXIT_FAILURE;
    }
    lock_fd = daemon_support_lock_instance(DAEMON_LOCK_FILE);
    if (lock_fd < 0) {
        syslog(LOG_ERR, "Another daemon instance is running or lock failed: "
               "%s", strerror(errno));
        free(alerts);
        return EXIT_FAILURE;
    }
    uevent_fd = daemon_support_open_uevent_socket(0);
    if (uevent_fd < 0)
        syslog(LOG_WARNING, "Hot-plug monitoring unavailable: %s",
               strerror(errno));
    if (daemon_support_watchdog_init(&watchdog) != 0) {
        syslog(LOG_WARNING, "Systemd watchdog initialization failed: %s",
               strerror(errno));
        memset(&watchdog, 0, sizeof(watchdog));
    }
    syslog(LOG_NOTICE, "Daemon started; checking %d enclosure%s every %d "
           "seconds", enclosure_count, enclosure_count == 1 ? "" : "s",
           interval);
    daemon_support_notify_ready("Monitoring disk enclosures");
    while (!stop_requested) {
        int alert_count = 0;
        char failed_sources[16][256];
        int failed_count = 0;
        bool sample_history =
            !last_history_sample ||
            time(NULL) - last_history_sample >= HISTORY_INTERVAL;

        if (rediscover && auto_discover) {
            int discovered = discover_populated_enclosures(
                enclosure_paths, 16);

            if (discovered > 0) {
                enclosure_count = discovered;
                syslog(LOG_NOTICE, "Hot-plug rescan found %d enclosure%s",
                       enclosure_count, enclosure_count == 1 ? "" : "s");
            }
            rediscover = false;
        }
        if (reload_requested) {
            struct thresholds old_limits = limits;
            struct notification_config old_notifications = notifications;

            reload_requested = 0;
            reset_config_defaults();
            if (!load_config(config_path, true) ||
                !validate_daemon_config(config_path)) {
                limits = old_limits;
                notifications = old_notifications;
                syslog(LOG_ERR, "Configuration reload failed; retaining "
                       "previous settings");
            } else {
                if (!interval_overridden)
                    interval = (int)notifications.daemon_interval;
                syslog(LOG_NOTICE, "Configuration reloaded; interval %d "
                       "seconds", interval);
            }
            daemon_support_notify_status("Scanning disk enclosures");
        }

        for (int i = 0; i < enclosure_count; i++) {
            int count = scan_enclosure(enclosure_paths[i], slots, MAX_SLOTS);

            if (count < 0) {
                char id[256];
                char summary[256];
                char detail[1024];
                int saved_errno = errno;

                snprintf(id, sizeof(id), "scan:%s", enclosure_paths[i]);
                snprintf(summary, sizeof(summary),
                         "Cannot scan enclosure %.180s", enclosure_paths[i]);
                snprintf(detail, sizeof(detail), "Error: %s",
                         strerror(saved_errno));
                snprintf(failed_sources[failed_count],
                         sizeof(failed_sources[failed_count]), "%s",
                         enclosure_paths[i]);
                failed_count++;
                add_alert(alerts, capacity, &alert_count, id,
                          enclosure_paths[i], SEV_CRIT,
                          notifications.notify_critical,
                          fingerprint_text(detail), summary, detail);
                continue;
            }
            read_enclosure_health(enclosure_paths[i]);
            collect_daemon_alerts(enclosure_paths[i], slots, count, alerts,
                                  capacity, &alert_count);
            schedule_self_tests(slots, count);
            if (sample_history)
                record_history(enclosure_paths[i], slots, count, true);
        }
        process_daemon_alerts(alerts, alert_count, failed_sources,
                              failed_count);
        daemon_support_notify_status("Waiting for next scan");
        for (int elapsed = 0; elapsed < interval && !stop_requested;) {
            int delay = interval - elapsed;
            int result;

            if (delay > 1)
                delay = 1;
            struct pollfd event = {
                .fd = uevent_fd,
                .events = POLLIN
            };

            result = poll(uevent_fd >= 0 ? &event : NULL,
                          uevent_fd >= 0 ? 1 : 0, delay * 1000);
            daemon_support_watchdog_maybe_ping(&watchdog);
            if (reload_requested)
                break;
            if (result > 0 && (event.revents & POLLIN)) {
                bool relevant = false;
                struct daemon_support_uevent last_event;

                if (daemon_support_drain_uevents(
                        uevent_fd, &relevant, &last_event, NULL) == 0 &&
                    relevant) {
                    syslog(LOG_NOTICE,
                           "Hot-plug event %s/%s triggered immediate rescan",
                           last_event.action, last_event.subsystem);
                    rediscover = true;
                    break;
                }
            }
            if (result >= 0)
                elapsed += delay;
            else if (errno != EINTR)
                break;
        }
    }
    daemon_support_notify_stopping("Stopping enclosure monitoring");
    syslog(LOG_NOTICE, "Daemon stopped");
    if (uevent_fd >= 0)
        close(uevent_fd);
    close(lock_fd);
    free(alerts);
    return EXIT_SUCCESS;
}

static bool send_test_email(void)
{
    char hostname[256] = "unknown-host";
    char subject[512];
    char body[1024];

    gethostname(hostname, sizeof(hostname));
    hostname[sizeof(hostname) - 1] = '\0';
    snprintf(subject, sizeof(subject),
             "[enclosure-monitor] test notification from %s", hostname);
    snprintf(body, sizeof(body),
             "This is a test notification from enclosure-monitor on %s.\n"
             "Mail delivery through %.800s is working.\n",
             hostname, notifications.sendmail_path);
    return submit_mail(subject, body);
}

static void json_string(const char *value)
{
    putchar('"');
    for (; *value; value++) {
        unsigned char character = (unsigned char)*value;

        if (character == '"' || character == '\\')
            printf("\\%c", character);
        else if (character == '\n')
            printf("\\n");
        else if (character >= 0x20)
            putchar(character);
    }
    putchar('"');
}

static void json_u64(uint64_t value)
{
    if (value == UINT64_MAX)
        printf("null");
    else
        printf("%" PRIu64, value);
}

static void json_long(long value)
{
    if (value < 0)
        printf("null");
    else
        printf("%ld", value);
}

static void export_json(const char *enclosure_path,
                        const struct slot *slots, int count)
{
    printf("{\"timestamp\":%ld,\"enclosure\":", (long)time(NULL));
    json_string(enclosure_path);
    printf(",\"hardware\":{\"vendor\":");
    json_string(enclosure_health.vendor);
    printf(",\"product\":");
    json_string(enclosure_health.product);
    printf(",\"firmware\":");
    json_string(enclosure_health.firmware);
    printf(",\"serial\":");
    json_string(enclosure_health.serial);
    printf(",\"logical_identifier\":\"0x%016" PRIx64 "\"",
           enclosure_health.ses.enclosure_logical_identifier);
    printf(",\"ses_status_flags\":{\"invalid_operation\":%s,"
           "\"information\":%s,\"noncritical\":%s,\"critical\":%s,"
           "\"unrecoverable\":%s}",
           enclosure_health.ses.invalid_operation ? "true" : "false",
           enclosure_health.ses.information ? "true" : "false",
           enclosure_health.ses.noncritical ? "true" : "false",
           enclosure_health.ses.critical ? "true" : "false",
           enclosure_health.ses.unrecoverable ? "true" : "false");
    printf(",\"hba_model\":");
    json_string(enclosure_health.hba_model);
    printf(",\"hba_firmware\":");
    json_string(enclosure_health.hba_firmware);
    printf(",\"hba_bios\":");
    json_string(enclosure_health.hba_bios);
    printf(",\"hba_chip\":");
    json_string(enclosure_health.hba_chip);
    printf(",\"hba_driver\":");
    json_string(enclosure_health.hba_driver);
    printf(",\"hba_driver_version\":");
    json_string(enclosure_health.hba_driver_version);
    printf(",\"hba_mode\":");
    json_string(enclosure_health.hba_mode);
    printf(",\"hba_sas_address\":");
    json_string(enclosure_health.hba_sas_address);
    printf(",\"hba_pci_address\":");
    json_string(enclosure_health.hba_pci_address);
    printf(",\"hba_pci_id\":");
    json_string(enclosure_health.hba_pci_id);
    printf(",\"hba_pci_subsystem_id\":");
    json_string(enclosure_health.hba_pci_subsystem_id);
    printf(",\"hba_physical_slot\":");
    json_string(enclosure_health.hba_physical_slot);
    printf(",\"hba_pcie_current_speed\":");
    json_string(enclosure_health.hba_pcie_current_speed);
    printf(",\"hba_pcie_max_speed\":");
    json_string(enclosure_health.hba_pcie_max_speed);
    printf(",\"hba_pcie_current_width\":");
    json_long(enclosure_health.hba_pcie_current_width);
    printf(",\"hba_pcie_max_width\":");
    json_long(enclosure_health.hba_pcie_max_width);
    printf(",\"hba_pcie_width_downgraded\":%s",
           enclosure_health.hba_pcie_current_width > 0 &&
                   enclosure_health.hba_pcie_max_width >
                       enclosure_health.hba_pcie_current_width ?
               "true" : "false");
    printf(",\"hba_queue_depth\":");
    json_long(enclosure_health.hba_queue_depth);
    printf(",\"hba_max_queue_depth\":");
    json_long(enclosure_health.hba_max_queue_depth);
    printf(",\"hba_reply_queues\":");
    json_long(enclosure_health.hba_reply_queues);
    printf(",\"hba_resets\":");
    json_long(enclosure_health.hba_resets);
    printf(",\"hba_host_busy\":");
    json_long(enclosure_health.hba_host_busy);
    printf(",\"hba_recovery\":");
    json_long(enclosure_health.hba_recovery);
    printf(",\"hba_aer_correctable\":");
    json_long(enclosure_health.hba_aer_correctable);
    printf(",\"hba_aer_nonfatal\":");
    json_long(enclosure_health.hba_aer_nonfatal);
    printf(",\"hba_aer_fatal\":");
    json_long(enclosure_health.hba_aer_fatal);
    printf(",\"sas_modules\":[");
    for (size_t i = 0; i < enclosure_health.sas_module_count; i++) {
        const struct sas_module_info *module =
            &enclosure_health.sas_modules[i];
        char sas_address[24] = "";

        if (i)
            putchar(',');
        if (module->additional_status_valid)
            snprintf(sas_address, sizeof(sas_address),
                     "0x%016" PRIx64, module->sas_address);
        printf("{\"name\":");
        json_string(module->name);
        printf(",\"linux_name\":");
        json_string(module->sysfs_name);
        printf(",\"vendor\":");
        json_string(module->vendor);
        printf(",\"product\":");
        json_string(module->product);
        printf(",\"revision\":");
        json_string(module->revision);
        printf(",\"status\":");
        json_string(module->status);
        printf(",\"active_path\":%s,\"phy_count\":",
               module->active_path ? "true" : "false");
        if (module->additional_status_valid)
            printf("%u", module->phy_count);
        else
            printf("null");
        printf(",\"sas_address\":");
        if (module->additional_status_valid)
            json_string(sas_address);
        else
            printf("null");
        putchar('}');
    }
    printf("],\"ses_components\":[");
    for (size_t i = 0;
         i < enclosure_health.ses.component_element_count; i++) {
        const struct ses_parser_component_element *element =
            &enclosure_health.ses.component_elements[i];

        if (i)
            putchar(',');
        printf("{\"type\":");
        json_string(ses_component_type_name(element->element_type));
        printf(",\"index\":%zu,\"name\":", element->element_index);
        json_string(element->name);
        printf(",\"status\":");
        json_string(element->status_name);
        printf(",\"installed\":%s,\"descriptor\":",
               element->installed ? "true" : "false");
        json_string(element->descriptor);
        printf(",\"value\":");
        if (element->value_valid)
            printf("%d", element->value);
        else
            printf("null");
        printf(",\"value_unit\":");
        if (element->element_type == SES_COMPONENT_COOLING)
            json_string("rpm");
        else if (element->element_type == SES_COMPONENT_VOLTAGE)
            json_string("centivolts");
        else if (element->element_type == SES_COMPONENT_CURRENT)
            json_string("centiamps");
        else
            printf("null");
        printf(",\"identify\":%s,\"do_not_remove\":%s,"
               "\"hot_swap\":%s,\"fail\":%s,\"requested_on\":%s,"
               "\"off\":%s,\"overtemperature_failure\":%s,"
               "\"temperature_warning\":%s,\"ac_failure\":%s,"
               "\"dc_failure\":%s,\"dc_overvoltage\":%s,"
               "\"dc_undervoltage\":%s,\"dc_overcurrent\":%s,"
               "\"warning_over\":%s,\"warning_under\":%s,"
               "\"critical_over\":%s,\"critical_under\":%s,"
               "\"report\":%s,\"mated\":%s,"
               "\"connector_overcurrent\":%s,"
               "\"connector_type\":%u,"
               "\"connector_physical_link\":%u}",
               element->identify ? "true" : "false",
               element->do_not_remove ? "true" : "false",
               element->hot_swap ? "true" : "false",
               element->fail ? "true" : "false",
               element->requested_on ? "true" : "false",
               element->off ? "true" : "false",
               element->overtemperature_failure ? "true" : "false",
               element->temperature_warning ? "true" : "false",
               element->ac_failure ? "true" : "false",
               element->dc_failure ? "true" : "false",
               element->dc_overvoltage ? "true" : "false",
               element->dc_undervoltage ? "true" : "false",
               element->dc_overcurrent ? "true" : "false",
               element->warning_over ? "true" : "false",
               element->warning_under ? "true" : "false",
               element->critical_over ? "true" : "false",
               element->critical_under ? "true" : "false",
               element->report ? "true" : "false",
               element->mated ? "true" : "false",
               element->connector_overcurrent ? "true" : "false",
               element->connector_type,
               element->connector_physical_link);
    }
    printf("],\"psu_total\":%d,\"psu_ok\":%d,\"fan_total\":%d,"
           "\"fan_ok\":%d,\"fan_min_rpm\":%d,\"fan_max_rpm\":%d,"
           "\"temperature_max\":%d,\"voltage_min\":%.2f,"
           "\"voltage_max\":%.2f,\"current_min\":%.2f,"
           "\"current_max\":%.2f,\"fault_count\":%d",
           enclosure_health.psu_total, enclosure_health.psu_ok,
           enclosure_health.fan_total, enclosure_health.fan_ok,
           enclosure_health.fan_min_rpm, enclosure_health.fan_max_rpm,
           enclosure_health.temperature_max,
           enclosure_health.voltage_min_centivolts / 100.0,
           enclosure_health.voltage_max_centivolts / 100.0,
           enclosure_health.current_min_centiamps / 100.0,
           enclosure_health.current_max_centiamps / 100.0,
           enclosure_health.fault_count);
    printf(",\"temperature_sensors\":[");
    for (size_t i = 0;
         i < enclosure_health.ses.temperature_element_count; i++) {
        const struct ses_parser_temperature_element *sensor =
            &enclosure_health.ses.temperature_elements[i];

        if (i)
            putchar(',');
        printf("{\"name\":");
        json_string(sensor->name);
        printf(",\"status\":");
        json_string(sensor->status_name);
        printf(",\"status_code\":%u,\"installed\":%s,"
               "\"temperature\":",
               sensor->status_code, sensor->installed ? "true" : "false");
        if (sensor->temperature_valid)
            printf("%d", sensor->temperature_celsius);
        else
            printf("null");
        printf(",\"over_temperature_warning\":%s,"
               "\"over_temperature_failure\":%s,"
               "\"under_temperature_warning\":%s,"
               "\"under_temperature_failure\":%s",
               sensor->ot_warning ? "true" : "false",
               sensor->ot_failure ? "true" : "false",
               sensor->ut_warning ? "true" : "false",
               sensor->ut_failure ? "true" : "false");
        printf(",\"thresholds\":");
        if (sensor->thresholds_valid) {
            printf("{\"low_critical\":");
            if (sensor->low_critical_valid)
                printf("%d", sensor->low_critical_celsius);
            else
                printf("null");
            printf(",\"low_warning\":");
            if (sensor->low_warning_valid)
                printf("%d", sensor->low_warning_celsius);
            else
                printf("null");
            printf(",\"high_warning\":");
            if (sensor->high_warning_valid)
                printf("%d", sensor->high_warning_celsius);
            else
                printf("null");
            printf(",\"high_critical\":");
            if (sensor->high_critical_valid)
                printf("%d", sensor->high_critical_celsius);
            else
                printf("null");
            putchar('}');
        } else {
            printf("null");
        }
        putchar('}');
    }
    printf("]},\"drives\":[");
    for (int i = 0; i < count; i++) {
        const struct slot *slot = &slots[i];

        if (i)
            putchar(',');
        printf("{\"bay\":%d,\"device\":", slot->ses_slot + 1);
        json_string(slot->device);
        printf(",\"status\":");
        json_string(severity_name(slot->severity));
        printf(",\"model\":");
        json_string(slot->model);
        printf(",\"serial\":");
        json_string(slot->serial);
        printf(",\"interface\":");
        json_string(slot->interface);
        printf(",\"firmware\":");
        json_string(slot->firmware);
        printf(",\"form_factor\":");
        json_string(slot->form_factor);
        printf(",\"provisioning\":");
        json_string(slot->provisioning);
        printf(",\"self_test_history\":");
        json_string(slot->self_test_history);
        printf(",\"wwn\":");
        json_string(slot->wwn);
        printf(",\"smart_health\":");
        json_string(slot->smart_health);
        printf(",\"power_status\":");
        if (slot->power_status >= 0)
            json_string(slot->power_status ? "on" : "off");
        else
            printf("null");
        printf(",\"temperature\":%ld,\"power_on_hours\":%ld,"
               "\"temperature_trip\":%ld,\"power_cycles\":%ld,"
               "\"logical_block_size\":%ld,\"physical_block_size\":%ld,"
               "\"rpm\":%ld,\"load_cycles\":%ld,\"blocks_read\":",
               slot->temperature, slot->power_on_hours,
               slot->temperature_trip, slot->power_cycles,
               slot->logical_block_size, slot->physical_block_size,
               slot->rpm, slot->load_cycles);
        json_u64(slot->blocks_read);
        printf(",\"blocks_written\":");
        json_u64(slot->blocks_written);
        printf(",\"read_commands\":");
        json_u64(slot->read_commands);
        printf(",\"write_commands\":");
        json_u64(slot->write_commands);
        printf(",\"firmware_mismatch\":%s,\"reallocated\":%ld,"
               "\"pending\":%ld,\"uncorrectable\":%ld,"
               "\"sas_grown_defects\":%ld,\"sas_read_uncorrected\":%ld,"
               "\"sas_write_uncorrected\":%ld,"
               "\"sas_verify_uncorrected\":%ld,"
               "\"sas_non_medium_errors\":%ld,"
               "\"sas_link_rate_mbps\":%ld,\"sas_invalid_dwords\":%ld,"
               "\"sas_disparity_errors\":%ld,\"sas_loss_sync\":%ld,"
               "\"sas_phy_resets\":%ld",
               slot->firmware_mismatch ? "true" : "false",
               slot->reallocated, slot->pending, slot->uncorrectable,
               slot->sas_grown_defects,
               slot->sas_read_uncorrected, slot->sas_write_uncorrected,
               slot->sas_verify_uncorrected, slot->sas_non_medium_errors,
               slot->sas_link_rate_mbps, slot->sas_invalid_dwords,
               slot->sas_disparity_errors, slot->sas_loss_sync,
               slot->sas_phy_resets);
        printf(",\"sas_ports\":[");
        for (size_t port_index = 0;
             port_index < slot->sas_ports.count; port_index++) {
            const struct em_sas_port *port =
                &slot->sas_ports.ports[port_index];

            if (port_index)
                putchar(',');
            printf("{\"relative_target_port\":%u,\"link_rate_mbps\":",
                   port->relative_target_port);
            json_long(port->link_rate_mbps);
            printf(",\"sas_address\":\"0x%016" PRIx64 "\","
                   "\"attached_sas_address\":\"0x%016" PRIx64 "\","
                   "\"attached_phy_identifier\":%u,"
                   "\"invalid_dwords\":%u,\"disparity_errors\":%u,"
                   "\"loss_sync\":%u,\"phy_resets\":%u}",
                   port->sas_address, port->attached_sas_address,
                   port->attached_phy_identifier, port->invalid_dwords,
                   port->disparity_errors, port->loss_sync,
                   port->phy_resets);
        }
        printf("],\"sas_background_scan\":");
        if (slot->sas_background_scan_present)
            printf("{\"status\":%u,\"active\":%s,\"progress\":%.4f,"
                   "\"scans_performed\":%ld,"
                   "\"medium_scans_performed\":%ld}",
                   slot->sas_background_scan_status,
                   slot->sas_background_scan_active ? "true" : "false",
                   slot->sas_background_scan_progress_raw *
                       100.0 / 65536.0,
                   slot->sas_background_scans,
                   slot->sas_background_medium_scans);
        else
            printf("null");
        printf(",\"sas_power_transitions\":{\"active\":");
        json_long(slot->sas_power_active_transitions);
        printf(",\"idle_a\":");
        json_long(slot->sas_power_idle_a_transitions);
        printf(",\"idle_b\":");
        json_long(slot->sas_power_idle_b_transitions);
        printf(",\"idle_c\":");
        json_long(slot->sas_power_idle_c_transitions);
        printf(",\"standby_z\":");
        json_long(slot->sas_power_standby_z_transitions);
        printf(",\"standby_y\":");
        json_long(slot->sas_power_standby_y_transitions);
        printf("},\"zfs_pool\":");
        json_string(slot->zfs_pool);
        printf(",\"zfs_vdev\":");
        json_string(slot->zfs_vdev);
        printf(",\"zfs_state\":");
        json_string(slot->zfs_state);
        printf(",\"zfs_read\":%ld,\"zfs_write\":%ld,\"zfs_checksum\":%ld}",
               slot->zfs_read, slot->zfs_write, slot->zfs_checksum);
    }
    printf("]}\n");
}

static void csv_string(const char *value)
{
    putchar('"');
    for (; *value; value++) {
        if (*value == '"')
            putchar('"');
        putchar(*value);
    }
    putchar('"');
}

static void csv_u64(uint64_t value)
{
    if (value != UINT64_MAX)
        printf("%" PRIu64, value);
}

static void export_csv(const struct slot *slots, int count)
{
    printf("bay,device,status,model,serial,interface,firmware,wwn,"
           "logical_block_size,physical_block_size,rpm,temperature,"
           "temperature_trip,power_on_hours,power_cycles,load_cycles,"
           "blocks_read,blocks_written,read_commands,write_commands,"
           "reallocated,pending,uncorrectable,sas_grown_defects,"
           "sas_read_uncorrected,sas_write_uncorrected,"
           "sas_verify_uncorrected,sas_non_medium_errors,"
           "sas_link_rate_mbps,sas_invalid_dwords,sas_disparity_errors,"
           "sas_loss_sync,sas_phy_resets,zfs_pool,zfs_vdev,zfs_state,"
           "zfs_read,zfs_write,zfs_checksum\n");
    for (int i = 0; i < count; i++) {
        const struct slot *slot = &slots[i];

        printf("%d,", slot->ses_slot + 1);
        csv_string(slot->device);
        putchar(',');
        csv_string(severity_name(slot->severity));
        putchar(',');
        csv_string(slot->model);
        putchar(',');
        csv_string(slot->serial);
        putchar(',');
        csv_string(slot->interface);
        putchar(',');
        csv_string(slot->firmware);
        putchar(',');
        csv_string(slot->wwn);
        printf(",%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,",
               slot->logical_block_size, slot->physical_block_size,
               slot->rpm, slot->temperature, slot->temperature_trip,
               slot->power_on_hours, slot->power_cycles, slot->load_cycles);
        csv_u64(slot->blocks_read);
        putchar(',');
        csv_u64(slot->blocks_written);
        putchar(',');
        csv_u64(slot->read_commands);
        putchar(',');
        csv_u64(slot->write_commands);
        printf(",%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,",
               slot->reallocated, slot->pending, slot->uncorrectable,
               slot->sas_grown_defects,
               slot->sas_read_uncorrected, slot->sas_write_uncorrected,
               slot->sas_verify_uncorrected, slot->sas_non_medium_errors,
               slot->sas_link_rate_mbps, slot->sas_invalid_dwords,
               slot->sas_disparity_errors, slot->sas_loss_sync,
               slot->sas_phy_resets);
        csv_string(slot->zfs_pool);
        putchar(',');
        csv_string(slot->zfs_vdev);
        putchar(',');
        csv_string(slot->zfs_state);
        printf(",%ld,%ld,%ld\n", slot->zfs_read, slot->zfs_write,
               slot->zfs_checksum);
    }
}

static const char *optional_long_text(long value, char *buffer, size_t size)
{
    if (value < 0)
        return "unavailable";
    snprintf(buffer, size, "%ld", value);
    return buffer;
}

static void render_hba_trend(void)
{
    FILE *file = fopen(HBA_HISTORY_FILE, "r");
    char line[1024];
    time_t cutoff = time(NULL) - 24 * 60 * 60;
    long first_resets = -1, last_resets = -1;
    long first_correctable = -1, last_correctable = -1;
    long first_nonfatal = -1, last_nonfatal = -1;
    long first_fatal = -1, last_fatal = -1;
    long minimum_width = LONG_MAX, maximum_width = LONG_MIN;
    int samples = 0;

    if (!file)
        return;
    while (fgets(line, sizeof(line), file)) {
        long timestamp;
        long width, resets, correctable, nonfatal, fatal;
        char enclosure[PATH_MAX];
        char pci[FIELD_LEN];

        if (sscanf(line, "%ld,%4095[^,],%127[^,],%ld,%ld,%ld,%ld,%ld",
                   &timestamp, enclosure, pci, &width, &resets,
                   &correctable, &nonfatal, &fatal) != 8 ||
            timestamp < cutoff ||
            strcmp(pci, enclosure_health.hba_pci_address))
            continue;
        (void)enclosure;
        if (samples == 0) {
            first_resets = resets;
            first_correctable = correctable;
            first_nonfatal = nonfatal;
            first_fatal = fatal;
        }
        last_resets = resets;
        last_correctable = correctable;
        last_nonfatal = nonfatal;
        last_fatal = fatal;
        if (width >= 0 && width < minimum_width)
            minimum_width = width;
        if (width > maximum_width)
            maximum_width = width;
        samples++;
    }
    fclose(file);
    if (!samples)
        return;
    printf("  HBA 24-hour trend        %d samples", samples);
    if (minimum_width != LONG_MAX)
        printf(", width x%ld-x%ld", minimum_width, maximum_width);
    printf(", reset delta %+ld, AER C/N/F %+ld/%+ld/%+ld\n",
           last_resets - first_resets,
           last_correctable - first_correctable,
           last_nonfatal - first_nonfatal,
           last_fatal - first_fatal);
}

static const char *sas_connector_type_name(unsigned type)
{
    switch (type) {
    case 0x04:
        return "Mini SAS 4x active receptacle (SFF-8088)";
    default:
        return NULL;
    }
}

static void render_ses_components(uint8_t wanted_type)
{
    for (size_t i = 0;
         i < enclosure_health.ses.component_element_count; i++) {
        const struct ses_parser_component_element *element =
            &enclosure_health.ses.component_elements[i];
        char serial[FIELD_LEN] = "";
        char part[FIELD_LEN] = "";
        char firmware[FIELD_LEN] = "";
        char bootloader[FIELD_LEN] = "";
        char location[FIELD_LEN] = "";
        char connector_wwn[FIELD_LEN] = "";
        char flags[256] = "";
        bool warning;

        if (element->element_type != wanted_type || !element->installed)
            continue;
        (void)ses_descriptor_value(element->descriptor, "SN", serial,
                                   sizeof(serial));
        (void)ses_descriptor_value(element->descriptor, "PN", part,
                                   sizeof(part));
        (void)ses_descriptor_value(element->descriptor, "F1", firmware,
                                   sizeof(firmware));
        (void)ses_descriptor_value(element->descriptor, "BL", bootloader,
                                   sizeof(bootloader));
        (void)ses_descriptor_value(element->descriptor, "LO", location,
                                   sizeof(location));
        (void)ses_descriptor_value(element->descriptor, "WN", connector_wwn,
                                   sizeof(connector_wwn));
        append_ses_component_flags(element, flags, sizeof(flags));
        warning = strcmp(element->status_name, "OK") != 0 || flags[0];

        char connector_name[FIELD_LEN] = "";

        if (element->element_type == SES_COMPONENT_SAS_CONNECTOR)
            snprintf(connector_name, sizeof(connector_name),
                     "SAS module %zu port %zu",
                     element->element_index / 3U + 1U,
                     element->element_index % 3U + 1U);
        printf("  %-24.24s %s%s%s",
               location[0] ? location :
                   (connector_name[0] ? connector_name : element->name),
               warning ? severity_color(SEV_WARN) : "",
               element->status_name,
               warning ? color_reset() : "");
        if (element->element_type == SES_COMPONENT_COOLING &&
            element->value_valid)
            printf(", %d RPM", element->value);
        else if (element->element_type == SES_COMPONENT_VOLTAGE &&
                 element->value_valid)
            printf(", %.2f V", element->value / 100.0);
        else if (element->element_type == SES_COMPONENT_CURRENT &&
                 element->value_valid)
            printf(", %.2f A", element->value / 100.0);
        else if (element->element_type == SES_COMPONENT_SAS_CONNECTOR) {
            const char *connector_type =
                sas_connector_type_name(element->connector_type);

            if (connector_type)
                printf(", %s", connector_type);
            else
                printf(", type 0x%02x", element->connector_type);
            printf(", physical link 0x%02x",
                   element->connector_physical_link);
            if (connector_wwn[0])
                printf(", WWN %s", connector_wwn);
        }
        if (flags[0])
            printf(", %s", flags);
        putchar('\n');
        if (serial[0] || part[0] || firmware[0] || bootloader[0])
            printf("    serial %s, part %s, firmware %s%s%s\n",
                   serial[0] ? serial : "unavailable",
                   part[0] ? part : "unavailable",
                   firmware[0] ? firmware : "unavailable",
                   bootloader[0] ? ", bootloader " : "",
                   bootloader);
    }
}

static void render_hardware(void)
{
    char queue_depth[32], max_queue_depth[32], reply_queues[32];
    char host_busy[32], resets[32], recovery[32];
    char aer_correctable[32], aer_nonfatal[32], aer_fatal[32];

    if (!show_hardware_panel)
        return;
    printf("\nHardware and enclosure health:\n");
    printf("  Enclosure                %s %s, firmware %s\n",
           enclosure_health.vendor[0] ? enclosure_health.vendor : "unknown",
           enclosure_health.product[0] ? enclosure_health.product : "unknown",
           enclosure_health.firmware[0] ? enclosure_health.firmware :
                                          "unavailable");
    printf("  Enclosure identity       serial %s, logical ID 0x%016" PRIx64
           "\n",
           enclosure_health.serial[0] ? enclosure_health.serial :
                                         "unavailable",
           enclosure_health.ses.enclosure_logical_identifier);
    printf("  SES page status          INVOP=%d INFO=%d NONCRIT=%d CRIT=%d "
           "UNRECOV=%d\n",
           enclosure_health.ses.invalid_operation,
           enclosure_health.ses.information,
           enclosure_health.ses.noncritical,
           enclosure_health.ses.critical,
           enclosure_health.ses.unrecoverable);
    printf("  HBA                      %s, firmware %s, BIOS %s\n",
           enclosure_health.hba_model[0] ? enclosure_health.hba_model :
                                           "unknown",
           enclosure_health.hba_firmware[0] ?
               enclosure_health.hba_firmware : "unavailable",
           enclosure_health.hba_bios[0] ? enclosure_health.hba_bios :
                                          "unavailable");
    printf("  HBA controller           %s, SAS address %s, mode %s\n",
           enclosure_health.hba_chip[0] ? enclosure_health.hba_chip :
                                          "unavailable",
           enclosure_health.hba_sas_address[0] ?
               enclosure_health.hba_sas_address : "unavailable",
           enclosure_health.hba_mode[0] ? enclosure_health.hba_mode :
                                          "unavailable");
    printf("  HBA driver               %s %s\n",
           enclosure_health.hba_driver[0] ? enclosure_health.hba_driver :
                                            "unavailable",
           enclosure_health.hba_driver_version[0] ?
               enclosure_health.hba_driver_version : "");
    printf("  HBA PCI                  %s, slot %s, device %s, subsystem %s\n",
           enclosure_health.hba_pci_address[0] ?
               enclosure_health.hba_pci_address : "unavailable",
           enclosure_health.hba_physical_slot[0] ?
               enclosure_health.hba_physical_slot : "unavailable",
           enclosure_health.hba_pci_id[0] ?
               enclosure_health.hba_pci_id : "unavailable",
           enclosure_health.hba_pci_subsystem_id[0] ?
               enclosure_health.hba_pci_subsystem_id : "unavailable");
    if (enclosure_health.hba_pcie_current_speed[0] &&
        enclosure_health.hba_pcie_max_speed[0] &&
        enclosure_health.hba_pcie_current_width > 0 &&
        enclosure_health.hba_pcie_max_width > 0) {
        bool downgraded =
            enclosure_health.hba_pcie_max_width >
            enclosure_health.hba_pcie_current_width;

        printf("  HBA PCIe link            %s x%ld (maximum %s x%ld)%s%s%s\n",
               enclosure_health.hba_pcie_current_speed,
               enclosure_health.hba_pcie_current_width,
               enclosure_health.hba_pcie_max_speed,
               enclosure_health.hba_pcie_max_width,
               downgraded ? severity_color(SEV_WARN) : "",
               downgraded ? " WIDTH DOWNGRADED" : "",
               downgraded ? color_reset() : "");
    } else {
        printf("  HBA PCIe link            unavailable\n");
    }
    printf("  HBA queues               depth %s/%s, reply queues %s, "
           "busy %s\n",
           optional_long_text(enclosure_health.hba_queue_depth,
                              queue_depth, sizeof(queue_depth)),
           optional_long_text(enclosure_health.hba_max_queue_depth,
                              max_queue_depth, sizeof(max_queue_depth)),
           optional_long_text(enclosure_health.hba_reply_queues,
                              reply_queues, sizeof(reply_queues)),
           optional_long_text(enclosure_health.hba_host_busy,
                              host_busy, sizeof(host_busy)));
    printf("  HBA health               resets %s, recovery %s, "
           "PCIe AER C/N/F %s/%s/%s\n",
           optional_long_text(enclosure_health.hba_resets,
                              resets, sizeof(resets)),
           optional_long_text(enclosure_health.hba_recovery,
                              recovery, sizeof(recovery)),
           optional_long_text(enclosure_health.hba_aer_correctable,
                              aer_correctable, sizeof(aer_correctable)),
           optional_long_text(enclosure_health.hba_aer_nonfatal,
                              aer_nonfatal, sizeof(aer_nonfatal)),
           optional_long_text(enclosure_health.hba_aer_fatal,
                              aer_fatal, sizeof(aer_fatal)));
    render_hba_trend();
    for (size_t i = 0; i < enclosure_health.sas_module_count; i++) {
        const struct sas_module_info *module =
            &enclosure_health.sas_modules[i];
        bool healthy = !strcmp(module->status, "OK");

        printf("  SAS module %-2zu            %s %s, revision %s%s\n",
               i + 1U,
               module->vendor[0] ? module->vendor : "unknown",
               module->product[0] ? module->product : "unknown",
               module->revision[0] ? module->revision : "unavailable",
               module->active_path ? " (active enclosure path)" : "");
        printf("    %-22s %s%s%s",
               module->sysfs_name[0] ? module->sysfs_name : module->name,
               healthy ? "" : severity_color(SEV_WARN),
               module->status[0] ? module->status : "Unknown",
               healthy ? "" : color_reset());
        if (module->additional_status_valid)
            printf(", %u PHYs, SAS address 0x%016" PRIx64,
                   module->phy_count, module->sas_address);
        else
            printf(", additional status unavailable");
        putchar('\n');
    }
    render_ses_components(SES_COMPONENT_CONTROLLER);
    render_ses_components(SES_COMPONENT_POWER_SUPPLY);
    render_ses_components(SES_COMPONENT_COOLING);
    render_ses_components(SES_COMPONENT_VOLTAGE);
    render_ses_components(SES_COMPONENT_CURRENT);
    render_ses_components(SES_COMPONENT_SAS_CONNECTOR);
    render_ses_components(SES_COMPONENT_AUDIBLE_ALARM);
    render_ses_components(SES_COMPONENT_ENCLOSURE);
    printf("  Power supplies           %d/%d healthy\n",
           enclosure_health.psu_ok, enclosure_health.psu_total);
    printf("  Fans                     %d/%d healthy, %d-%d RPM\n",
           enclosure_health.fan_ok, enclosure_health.fan_total,
           enclosure_health.fan_min_rpm, enclosure_health.fan_max_rpm);
    printf("  Temperature sensors      %d/%d healthy, maximum %dC\n",
           enclosure_health.temperature_ok,
           enclosure_health.temperature_total,
           enclosure_health.temperature_max);
    for (size_t i = 0;
         i < enclosure_health.ses.temperature_element_count; i++) {
        const struct ses_parser_temperature_element *sensor =
            &enclosure_health.ses.temperature_elements[i];
        bool warning = sensor->is_fault || sensor->ot_warning ||
                       sensor->ot_failure || sensor->ut_warning ||
                       sensor->ut_failure;
        char flags[96] = "";
        size_t used = 0;

        if (!sensor->installed)
            continue;
        if (sensor->ot_warning)
            append_text(flags, sizeof(flags), &used, " OT-WARN");
        if (sensor->ot_failure)
            append_text(flags, sizeof(flags), &used, " OT-FAIL");
        if (sensor->ut_warning)
            append_text(flags, sizeof(flags), &used, " UT-WARN");
        if (sensor->ut_failure)
            append_text(flags, sizeof(flags), &used, " UT-FAIL");
        printf("    %-24.24s %s%s%s",
               sensor->name,
               warning ? severity_color(SEV_WARN) : "",
               sensor->status_name,
               warning ? color_reset() : "");
        if (sensor->temperature_valid)
            printf(", %dC", sensor->temperature_celsius);
        else
            printf(", temperature unavailable");
        if (sensor->thresholds_valid) {
            printf(", limits low ");
            if (sensor->low_critical_valid)
                printf("%dC", sensor->low_critical_celsius);
            else
                printf("n/a");
            putchar('/');
            if (sensor->low_warning_valid)
                printf("%dC", sensor->low_warning_celsius);
            else
                printf("n/a");
            printf(", high ");
            if (sensor->high_warning_valid)
                printf("%dC", sensor->high_warning_celsius);
            else
                printf("n/a");
            putchar('/');
            if (sensor->high_critical_valid)
                printf("%dC", sensor->high_critical_celsius);
            else
                printf("n/a");
        }
        printf("%s\n", flags);
    }
    printf("  Voltage sensors          %d/%d healthy, %.2f-%.2f V\n",
           enclosure_health.voltage_ok, enclosure_health.voltage_total,
           enclosure_health.voltage_min_centivolts / 100.0,
           enclosure_health.voltage_max_centivolts / 100.0);
    printf("  Current sensors          %d/%d healthy, %.2f-%.2f A\n",
           enclosure_health.current_ok, enclosure_health.current_total,
           enclosure_health.current_min_centiamps / 100.0,
           enclosure_health.current_max_centiamps / 100.0);
    printf("  SES component faults     %d\n", enclosure_health.fault_count);
}

static void render(const char *enclosure_path, const struct slot *slots,
                   int count, int refresh_seconds, int selected_bay)
{
    char timestamp[64];
    time_t now = time(NULL);
    struct tm local_time;

    localtime_r(&now, &local_time);
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", &local_time);
    if (use_color)
        printf("\033[H\033[2J");
    printf("Disk Enclosure Monitor  %s\n", timestamp);
    printf("Enclosure: %s  Slots: %d  Refresh: %ds\n",
           enclosure_path, count, refresh_seconds);
    if (show_hardware_panel) {
        printf("[h] drive view  [n] enclosure  [r] refresh  [q] quit\n"
               "View: hardware only\n\n");
        if (runtime_warning[0])
            printf("%sWarning: %s%s\n\n", severity_color(SEV_WARN),
                   runtime_warning, color_reset());
        render_hardware();
        fflush(stdout);
        return;
    }
    printf("[arrows] select  [i] bay  [d] details  [e] events\n"
           "[a] alerts  [l] locate  [p] power  [t] test  [h] hardware  [w] replace  "
           "[f] filter  [s] sort  [n] enclosure  [r] refresh  [q] quit\n");
    printf("View: %s, sort=%s, selected=%s, details=%s, events=%s, "
           "alerts=%s\n\n",
           filter_problems ? "problems only" : "all drives",
           sort_mode == 1 ? "severity" : sort_mode == 2 ? "temperature" : "bay",
           selected_bay > 0 ? "yes" : "none",
           show_drive_details ? "shown" : "hidden",
           show_drive_details && show_detail_events ? "shown" : "hidden",
           show_alerts ? "shown" : "hidden");
    if (runtime_warning[0])
        printf("%sWarning: %s%s\n\n", severity_color(SEV_WARN),
               runtime_warning, color_reset());

    int width = terminal_columns();
    int columns = (width + 1) / (CARD_WIDTH + 1);

    if (columns > 6)
        columns = 6;
    if (filter_problems || sort_mode != 0)
        render_filtered_list(slots, count);
    else if (columns >= 2)
        render_grid(slots, count, columns);
    else
        render_list(slots, count);
    if (show_alerts)
        render_alerts(slots, count);
    if (show_drive_details)
        render_drive_details(slots, count, selected_bay);
    fflush(stdout);
}

static int prompt_for_bay(int maximum_bay)
{
    char input[4] = "";
    size_t length = 0;

    printf("\nEnter bay number (1-%d), or Esc to cancel: ", maximum_bay);
    fflush(stdout);

    while (!stop_requested) {
        struct pollfd descriptor = {
            .fd = STDIN_FILENO,
            .events = POLLIN
        };
        int result = poll(&descriptor, 1, -1);

        if (resize_requested)
            return -1;
        if (result <= 0 || !(descriptor.revents & POLLIN))
            continue;

        char key;
        if (read(STDIN_FILENO, &key, 1) != 1)
            continue;
        if (key == 27)
            return -1;
        if (key == '\r' || key == '\n') {
            int bay;

            if (length == 0) {
                putchar('\a');
                fflush(stdout);
                continue;
            }
            bay = atoi(input);
            if (bay >= 1 && bay <= maximum_bay)
                return bay;
            putchar('\a');
            fflush(stdout);
            continue;
        }
        if ((key == 127 || key == '\b') && length > 0) {
            length--;
            input[length] = '\0';
            printf("\b \b");
            fflush(stdout);
            continue;
        }
        if (isdigit((unsigned char)key) && length < sizeof(input) - 1) {
            input[length++] = key;
            input[length] = '\0';
            putchar(key);
            fflush(stdout);
        }
    }
    return -1;
}

static bool confirm_action(const char *message)
{
    printf("\n%s [y/N]: ", message);
    fflush(stdout);
    while (!stop_requested) {
        char key;

        if (read(STDIN_FILENO, &key, 1) != 1)
            continue;
        if (key == 'y' || key == 'Y') {
            printf("yes\n");
            return true;
        }
        if (key == 'n' || key == 'N' || key == '\r' ||
            key == '\n' || key == 27) {
            printf("no\n");
            return false;
        }
    }
    return false;
}

static bool toggle_locate(const char *enclosure_path, const struct slot *slot)
{
    char slot_name[32];
    char path[PATH_MAX + 64];
    char message[256];
    FILE *file;
    int new_value = slot->locate > 0 ? 0 : 1;

    snprintf(message, sizeof(message), "Turn locate LED %s for Bay %02d?",
             new_value ? "ON" : "OFF", slot->ses_slot + 1);
    if (!confirm_action(message))
        return false;
    snprintf(slot_name, sizeof(slot_name), "%d", slot->ses_slot);
    if (!build_path(path, sizeof(path), enclosure_path, slot_name, "/locate")) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Locate path is too long");
        return false;
    }
    file = fopen(path, "w");
    if (!file) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Locate LED failed: %s", strerror(errno));
        return false;
    }
    bool write_failed = fprintf(file, "%d\n", new_value) < 0;
    if (fclose(file) != 0)
        write_failed = true;
    if (write_failed) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Locate LED failed: %s", strerror(errno));
        return false;
    }
    snprintf(runtime_warning, sizeof(runtime_warning),
             "Bay %02d locate LED turned %s", slot->ses_slot + 1,
             new_value ? "on" : "off");
    return true;
}

static bool toggle_slot_power(const char *enclosure_path,
                              const struct slot *slot)
{
    char slot_name[32];
    char path[PATH_MAX + 64];
    char message[384];
    char reported_status[16];
    const char *new_status;
    FILE *file;
    int saved_errno = 0;
    bool write_failed;

    if (slot->power_status < 0) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Bay %02d does not report controllable slot power",
                 slot->ses_slot + 1);
        return false;
    }
    new_status = slot->power_status ? "off" : "on";
    if (slot->power_status && !strcmp(slot->zfs_state, "ONLINE")) {
        snprintf(message, sizeof(message),
                 "DANGER: Power OFF Bay %02d while its ZFS vdev is ONLINE? "
                 "This immediately degrades pool %s",
                 slot->ses_slot + 1,
                 slot->zfs_pool[0] ? slot->zfs_pool : "unknown");
    } else if (slot->power_status) {
        snprintf(message, sizeof(message),
                 "Power OFF Bay %02d? The drive will immediately become "
                 "unavailable", slot->ses_slot + 1);
    } else {
        snprintf(message, sizeof(message), "Power ON Bay %02d?",
                 slot->ses_slot + 1);
    }
    if (!confirm_action(message))
        return false;

    snprintf(slot_name, sizeof(slot_name), "%d", slot->ses_slot);
    if (!build_path(path, sizeof(path), enclosure_path, slot_name,
                    "/power_status")) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Slot power path is too long");
        return false;
    }
    file = fopen(path, "w");
    if (!file) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Bay %02d power control failed: %s",
                 slot->ses_slot + 1, strerror(errno));
        return false;
    }
    write_failed = fprintf(file, "%s\n", new_status) < 0;
    if (write_failed)
        saved_errno = errno;
    if (fclose(file) != 0) {
        write_failed = true;
        saved_errno = errno;
    }
    if (write_failed) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Bay %02d power control failed: %s",
                 slot->ses_slot + 1, strerror(saved_errno));
        return false;
    }
    if (!read_text_file(path, reported_status, sizeof(reported_status))) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Bay %02d power changed but could not be verified: %s",
                 slot->ses_slot + 1, strerror(errno));
        return false;
    }
    if (strcmp(reported_status, new_status)) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "Bay %02d power command did not take effect (reported %s)",
                 slot->ses_slot + 1, reported_status);
        return false;
    }
    snprintf(runtime_warning, sizeof(runtime_warning),
             "Bay %02d slot power turned %s", slot->ses_slot + 1,
             new_status);
    return true;
}

static int start_scsi_self_test(const char *device_path, bool extended)
{
    unsigned char command[6] = {
        0x1d, (unsigned char)((extended ? 2 : 1) << 5), 0, 0, 0, 0
    };
    unsigned char sense[64] = {0};
    sg_io_hdr_t request;
    int descriptor = open(device_path, O_RDWR | O_NONBLOCK);
    int result = 0;

    if (descriptor < 0)
        return -errno;
    memset(&request, 0, sizeof(request));
    request.interface_id = 'S';
    request.dxfer_direction = SG_DXFER_NONE;
    request.cmd_len = sizeof(command);
    request.mx_sb_len = sizeof(sense);
    request.cmdp = command;
    request.sbp = sense;
    request.timeout = 10000;
    if (ioctl(descriptor, SG_IO, &request) != 0)
        result = -errno;
    else if ((request.info & SG_INFO_OK_MASK) != SG_INFO_OK)
        result = -EIO;
    close(descriptor);
    return result;
}

static bool run_smart_test(const struct slot *slot, bool extended)
{
    const char *test_type = extended ? "long" : "short";
    SkSmartSelfTest test = extended ? SK_SMART_SELF_TEST_EXTENDED :
                                     SK_SMART_SELF_TEST_SHORT;
    SkDisk *disk = NULL;
    SkBool smart_available = FALSE;
    char device_path[PATH_MAX];
    int result;

    snprintf(device_path, sizeof(device_path), "/dev/%s", slot->device);
    result = sk_disk_open(device_path, &disk);
    if (result >= 0 &&
        sk_disk_smart_is_available(disk, &smart_available) >= 0 &&
        smart_available)
        result = sk_disk_smart_self_test(disk, test);
    else
        result = start_scsi_self_test(device_path, extended);
    if (disk)
        sk_disk_free(disk);
    if (result < 0) {
        snprintf(runtime_warning, sizeof(runtime_warning),
                 "SMART test failed: %s", strerror(-result));
        return false;
    }
    snprintf(runtime_warning, sizeof(runtime_warning),
             "%s SMART test started on Bay %02d", test_type,
             slot->ses_slot + 1);
    return true;
}

static bool start_smart_test(const struct slot *slot)
{
    char key;
    const char *test_type;
    char message[256];

    printf("\nSMART test for Bay %02d: [s] short, [l] long, [Esc] cancel: ",
           slot->ses_slot + 1);
    fflush(stdout);
    do {
        if (read(STDIN_FILENO, &key, 1) != 1)
            continue;
        if (key == 27)
            return false;
    } while (key != 's' && key != 'S' && key != 'l' && key != 'L');
    test_type = (key == 's' || key == 'S') ? "short" : "long";
    snprintf(message, sizeof(message),
             "Start %s SMART test on Bay %02d (%.32s)?",
             test_type, slot->ses_slot + 1, slot->device);
    if (!confirm_action(message))
        return false;
    return run_smart_test(slot, key == 'l' || key == 'L');
}

static void load_recent_events(const struct slot *slot)
{
    sd_journal *journal = NULL;
    char device_path[NAME_MAX + 8];
    int result;

    detail_events[0] = '\0';
    result = sd_journal_open(&journal, SD_JOURNAL_LOCAL_ONLY);
    if (result < 0) {
        snprintf(detail_events, sizeof(detail_events),
                 "  Unable to read journal events: %s\n", strerror(-result));
        return;
    }
    snprintf(device_path, sizeof(device_path), "/dev/%s", slot->device);
    sd_journal_seek_realtime_usec(
        journal, (uint64_t)(time(NULL) - 24 * 60 * 60) * 1000000ULL);
    while (sd_journal_next(journal) > 0) {
        const void *data;
        size_t length;
        const char *message;
        size_t message_length;
        char message_text[1025];
        size_t used;
        uint64_t timestamp;
        char timestamp_text[32] = "";
        char event[1200];

        if (sd_journal_get_data(journal, "MESSAGE", &data, &length) < 0 ||
            length <= strlen("MESSAGE="))
            continue;
        message = (const char *)data + strlen("MESSAGE=");
        message_length = length - strlen("MESSAGE=");
        if (message_length >= sizeof(message_text))
            message_length = sizeof(message_text) - 1;
        memcpy(message_text, message, message_length);
        message_text[message_length] = '\0';
        if (!strstr(message_text, device_path) &&
            (!slot->serial[0] || !strstr(message_text, slot->serial)) &&
            (!slot->wwn[0] || !strstr(message_text, slot->wwn)))
            continue;
        if (sd_journal_get_realtime_usec(journal, &timestamp) >= 0) {
            time_t seconds = (time_t)(timestamp / 1000000ULL);
            struct tm local_time;

            localtime_r(&seconds, &local_time);
            strftime(timestamp_text, sizeof(timestamp_text),
                     "%Y-%m-%d %H:%M:%S ", &local_time);
        }
        snprintf(event, sizeof(event), "  %s%.1000s\n", timestamp_text,
                 message_text);
        used = strlen(detail_events);
        if (used + strlen(event) + 1 >= sizeof(detail_events))
            break;
        strcat(detail_events, event);
    }
    sd_journal_close(journal);
    if (!detail_events[0])
        snprintf(detail_events, sizeof(detail_events),
                 "  No matching events in the last 24 hours.\n");
}

static int read_arrow_delta(void)
{
    struct pollfd input = {.fd = STDIN_FILENO, .events = POLLIN};
    char sequence[2];

    if (poll(&input, 1, 50) <= 0 || read(STDIN_FILENO, &sequence[0], 1) != 1 ||
        sequence[0] != '[')
        return 0;
    if (poll(&input, 1, 50) <= 0 || read(STDIN_FILENO, &sequence[1], 1) != 1)
        return 0;
    switch (sequence[1]) {
    case 'A':
        return -6;
    case 'B':
        return 6;
    case 'C':
        return 1;
    case 'D':
        return -1;
    default:
        return 0;
    }
}

static bool configure_terminal(void)
{
    struct termios raw;

    if (!isatty(STDIN_FILENO))
        return false;
    if (tcgetattr(STDIN_FILENO, &original_termios) != 0)
        return false;
    raw = original_termios;
    raw.c_lflag &= (tcflag_t)~(ICANON | ECHO);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0)
        return false;
    termios_changed = true;
    return true;
}

static bool parse_long_value(const char *value, long *result)
{
    char *end;
    long parsed;

    errno = 0;
    parsed = strtol(value, &end, 10);
    if (errno || end == value)
        return false;
    while (isspace((unsigned char)*end))
        end++;
    if (*end)
        return false;
    *result = parsed;
    return true;
}

static bool parse_bool_value(const char *value, bool *result)
{
    if (!strcasecmp(value, "true") || !strcasecmp(value, "yes") ||
        !strcmp(value, "1")) {
        *result = true;
        return true;
    }
    if (!strcasecmp(value, "false") || !strcasecmp(value, "no") ||
        !strcmp(value, "0")) {
        *result = false;
        return true;
    }
    return false;
}

static bool copy_config_value(char *destination, size_t capacity,
                              const char *value)
{
    int written = snprintf(destination, capacity, "%s", value);

    return written >= 0 && (size_t)written < capacity;
}

static bool load_config(const char *path, bool required)
{
    FILE *file = fopen(path, "r");
    char line[2048];
    char *key = NULL;
    int line_number = 0;

    if (!file) {
        if (!required && errno == ENOENT)
            return true;
        fprintf(stderr, "Cannot read config %s: %s\n", path, strerror(errno));
        return false;
    }
    while (fgets(line, sizeof(line), file)) {
        char *separator;
        char *value;

        line_number++;
        trim(line);
        if (!line[0] || line[0] == '#')
            continue;
        separator = strchr(line, '=');
        if (!separator) {
            fprintf(stderr, "%s:%d: invalid configuration line\n",
                    path, line_number);
            fclose(file);
            return false;
        }
        *separator = '\0';
        key = line;
        value = separator + 1;
        trim(key);
        trim(value);
        if (!key[0] || !value[0]) {
            fprintf(stderr, "%s:%d: setting requires a value\n",
                    path, line_number);
            fclose(file);
            return false;
        }
        if (!strcmp(key, "warn_reallocated") ||
            !strcmp(key, "crit_pending") ||
            !strcmp(key, "warn_uncorrectable") ||
            !strcmp(key, "warn_temperature") ||
            !strcmp(key, "crit_temperature") ||
            !strcmp(key, "daemon_interval") ||
            !strcmp(key, "reminder_interval") ||
            !strcmp(key, "mail_timeout") ||
            !strcmp(key, "expected_hba_pcie_width") ||
            !strcmp(key, "short_test_interval_days") ||
            !strcmp(key, "long_test_interval_days") ||
            !strcmp(key, "self_test_hour")) {
            long parsed;

            if (!parse_long_value(value, &parsed)) {
                fprintf(stderr, "%s:%d: %s requires an integer\n",
                        path, line_number, key);
                fclose(file);
                return false;
            }
            if (!strcmp(key, "warn_reallocated"))
                limits.warn_reallocated = parsed;
            else if (!strcmp(key, "crit_pending"))
                limits.crit_pending = parsed;
            else if (!strcmp(key, "warn_uncorrectable"))
                limits.warn_uncorrectable = parsed;
            else if (!strcmp(key, "warn_temperature"))
                limits.warn_temperature = parsed;
            else if (!strcmp(key, "crit_temperature"))
                limits.crit_temperature = parsed;
            else if (!strcmp(key, "daemon_interval"))
                notifications.daemon_interval = parsed;
            else if (!strcmp(key, "reminder_interval"))
                notifications.reminder_interval = parsed;
            else if (!strcmp(key, "mail_timeout"))
                notifications.mail_timeout = parsed;
            else if (!strcmp(key, "expected_hba_pcie_width"))
                notifications.expected_hba_pcie_width = parsed;
            else if (!strcmp(key, "short_test_interval_days"))
                notifications.short_test_interval_days = parsed;
            else if (!strcmp(key, "long_test_interval_days"))
                notifications.long_test_interval_days = parsed;
            else
                notifications.self_test_hour = parsed;
        } else if (!strcmp(key, "notify_warning") ||
                   !strcmp(key, "notify_critical") ||
                   !strcmp(key, "notify_unknown") ||
                   !strcmp(key, "notify_firmware_mismatch") ||
                   !strcmp(key, "notify_enclosure_fault") ||
                   !strcmp(key, "notify_hba_fault") ||
                   !strcmp(key, "notify_self_test")) {
            bool parsed;

            if (!parse_bool_value(value, &parsed)) {
                fprintf(stderr, "%s:%d: %s requires true or false\n",
                        path, line_number, key);
                fclose(file);
                return false;
            }
            if (!strcmp(key, "notify_warning"))
                notifications.notify_warning = parsed;
            else if (!strcmp(key, "notify_critical"))
                notifications.notify_critical = parsed;
            else if (!strcmp(key, "notify_unknown"))
                notifications.notify_unknown = parsed;
            else if (!strcmp(key, "notify_firmware_mismatch"))
                notifications.notify_firmware_mismatch = parsed;
            else if (!strcmp(key, "notify_enclosure_fault"))
                notifications.notify_enclosure_fault = parsed;
            else if (!strcmp(key, "notify_hba_fault"))
                notifications.notify_hba_fault = parsed;
            else
                notifications.notify_self_test = parsed;
        } else if (!strcmp(key, "mail_to")) {
            if (!copy_config_value(notifications.mail_to,
                                   sizeof(notifications.mail_to), value))
                goto value_too_long;
        } else if (!strcmp(key, "sendmail_path")) {
            if (!copy_config_value(notifications.sendmail_path,
                                   sizeof(notifications.sendmail_path), value))
                goto value_too_long;
        } else if (!strcmp(key, "state_file")) {
            if (!copy_config_value(notifications.state_file,
                                   sizeof(notifications.state_file), value))
                goto value_too_long;
        } else {
            fprintf(stderr, "%s:%d: unknown setting %s\n",
                    path, line_number, key);
            fclose(file);
            return false;
        }
    }
    fclose(file);
    if (limits.warn_reallocated < 0 || limits.crit_pending < 0 ||
        limits.warn_uncorrectable < 0 ||
        limits.warn_temperature < 0 || limits.crit_temperature < 0 ||
        limits.warn_temperature > limits.crit_temperature) {
        fprintf(stderr, "%s: invalid health threshold range\n", path);
        return false;
    }
    return true;

value_too_long:
    fprintf(stderr, "%s:%d: value for %s is too long\n",
            path, line_number, key);
    fclose(file);
    return false;
}

static bool validate_daemon_config(const char *path)
{
    char recipient_storage[sizeof(notifications.mail_to)];
    char *mail_arguments[67];

    if (notifications.daemon_interval < 1 ||
        notifications.daemon_interval > 86400 ||
        notifications.reminder_interval < 0 ||
        notifications.mail_timeout < 1 ||
        notifications.mail_timeout > 300 ||
        notifications.expected_hba_pcie_width < 0 ||
        notifications.expected_hba_pcie_width > 32 ||
        notifications.short_test_interval_days < 0 ||
        notifications.short_test_interval_days > 3650 ||
        notifications.long_test_interval_days < 0 ||
        notifications.long_test_interval_days > 3650 ||
        notifications.self_test_hour < 0 ||
        notifications.self_test_hour > 23) {
        fprintf(stderr, "%s: daemon_interval must be 1-86400 and "
                "reminder_interval must be nonnegative; mail_timeout must "
                "be 1-300; HBA width and self-test schedule values are "
                "invalid\n", path);
        return false;
    }
    if (!valid_mail_header_value(notifications.mail_to) ||
        build_mail_arguments(recipient_storage, sizeof(recipient_storage),
                             mail_arguments,
                             sizeof(mail_arguments) /
                                 sizeof(mail_arguments[0])) < 0) {
        fprintf(stderr, "%s: mail_to is missing or invalid\n", path);
        return false;
    }
    if (notifications.sendmail_path[0] != '/' ||
        access(notifications.sendmail_path, X_OK) != 0) {
        fprintf(stderr, "%s: sendmail_path must name an executable absolute "
                "path\n", path);
        return false;
    }
    if (notifications.state_file[0] != '/') {
        fprintf(stderr, "%s: state_file must be an absolute path\n", path);
        return false;
    }
    return true;
}

static void usage(const char *program)
{
    printf("Usage: %s [--interval SECONDS] [--enclosure PATH] [--once] "
           "[--export json|csv] [--config PATH] [--daemon|--test-email] "
           "[--check-config] [--version]\n",
           program);
}

int main(int argc, char **argv)
{
    char enclosure_path[PATH_MAX] = "";
    char enclosure_paths[16][PATH_MAX];
    struct slot slots[MAX_SLOTS];
    int refresh_seconds = 30;
    int selected_bay = 0;
    int enclosure_count = 0;
    int enclosure_index = 0;
    bool once = false;
    const char *export_format = NULL;
    const char *config_path = "/etc/enclosure-monitor.conf";
    bool custom_config = false;
    bool interval_set = false;
    bool daemon_mode = false;
    bool test_email = false;
    bool check_config = false;
    bool explicit_enclosure = false;
    bool interactive;

    reset_config_defaults();
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--interval") && i + 1 < argc) {
            refresh_seconds = atoi(argv[++i]);
            if (refresh_seconds < 1)
                refresh_seconds = 1;
            interval_set = true;
        } else if (!strcmp(argv[i], "--enclosure") && i + 1 < argc) {
            snprintf(enclosure_path, sizeof(enclosure_path), "%s", argv[++i]);
            explicit_enclosure = true;
        } else if (!strcmp(argv[i], "--once")) {
            once = true;
        } else if (!strcmp(argv[i], "--export") && i + 1 < argc) {
            export_format = argv[++i];
            if (strcmp(export_format, "json") &&
                strcmp(export_format, "csv")) {
                fprintf(stderr, "Export format must be json or csv\n");
                return EXIT_FAILURE;
            }
            once = true;
        } else if (!strcmp(argv[i], "--config") && i + 1 < argc) {
            config_path = argv[++i];
            custom_config = true;
        } else if (!strcmp(argv[i], "--daemon")) {
            daemon_mode = true;
        } else if (!strcmp(argv[i], "--test-email")) {
            test_email = true;
        } else if (!strcmp(argv[i], "--check-config")) {
            check_config = true;
        } else if (!strcmp(argv[i], "--version")) {
            printf("enclosure-monitor %s\n", ENCLOSURE_MONITOR_VERSION);
            return EXIT_SUCCESS;
        } else if (!strcmp(argv[i], "--help")) {
            usage(argv[0]);
            return EXIT_SUCCESS;
        } else {
            usage(argv[0]);
            return EXIT_FAILURE;
        }
    }
    if ((daemon_mode || test_email || check_config) &&
        (once || export_format)) {
        fprintf(stderr, "--daemon/--test-email/--check-config cannot be "
                "combined with --once or --export\n");
        return EXIT_FAILURE;
    }
    if ((daemon_mode ? 1 : 0) + (test_email ? 1 : 0) +
            (check_config ? 1 : 0) > 1) {
        fprintf(stderr, "--daemon, --test-email, and --check-config are "
                "mutually exclusive\n");
        return EXIT_FAILURE;
    }
    if (!load_config(config_path, custom_config || daemon_mode || test_email ||
                                      check_config))
        return EXIT_FAILURE;
    if ((daemon_mode || test_email || check_config) &&
        !validate_daemon_config(config_path))
        return EXIT_FAILURE;
    if (check_config) {
        printf("Configuration %s is valid\n", config_path);
        return EXIT_SUCCESS;
    }
    if (daemon_mode && !interval_set)
        refresh_seconds = (int)notifications.daemon_interval;
    openlog("enclosure-monitor", LOG_PID, LOG_DAEMON);
    if ((daemon_mode || test_email) && signal(SIGPIPE, SIG_IGN) == SIG_ERR) {
        fprintf(stderr, "Cannot ignore SIGPIPE: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
    if (test_email)
        return send_test_email() ? EXIT_SUCCESS : EXIT_FAILURE;

    if (enclosure_path[0]) {
        snprintf(enclosure_paths[0], sizeof(enclosure_paths[0]), "%s",
                 enclosure_path);
        enclosure_count = 1;
    } else {
        enclosure_count = discover_populated_enclosures(
            enclosure_paths, (int)(sizeof(enclosure_paths) /
                                   sizeof(enclosure_paths[0])));
        if (enclosure_count > 0)
            snprintf(enclosure_path, sizeof(enclosure_path), "%s",
                     enclosure_paths[0]);
        else if (!find_enclosure(enclosure_path, sizeof(enclosure_path))) {
            fprintf(stderr,
                    "No SES enclosure found under /sys/class/enclosure\n");
            return EXIT_FAILURE;
        } else {
            snprintf(enclosure_paths[0], sizeof(enclosure_paths[0]), "%s",
                     enclosure_path);
            enclosure_count = 1;
        }
    }

    use_color = !daemon_mode && isatty(STDOUT_FILENO);
    interactive = !daemon_mode && configure_terminal();
    if (!interactive && !daemon_mode)
        once = true;

    atexit(restore_terminal);
    if (!install_signal_handler(SIGINT, handle_signal) ||
        !install_signal_handler(SIGTERM, handle_signal) ||
        !install_signal_handler(SIGHUP, handle_reload) ||
        !install_signal_handler(SIGWINCH, handle_resize)) {
        fprintf(stderr, "Cannot install signal handlers: %s\n",
                strerror(errno));
        return EXIT_FAILURE;
    }
    if (use_color)
        printf("\033[?25l");
    initialize_history();
    if (daemon_mode)
        return run_daemon(enclosure_paths, enclosure_count, refresh_seconds,
                          config_path, interval_set, !explicit_enclosure);

    do {
        int count = scan_enclosure(enclosure_path, slots, MAX_SLOTS);

        if (count < 0) {
            fprintf(stderr, "Cannot read enclosure %s: %s\n",
                    enclosure_path, strerror(errno));
            return EXIT_FAILURE;
        }
        read_enclosure_health(enclosure_path);
        notify_health_changes(slots, count);
        record_history(enclosure_path, slots, count, false);
        if (export_format) {
            if (runtime_warning[0])
                fprintf(stderr, "Warning: %s\n", runtime_warning);
            if (!strcmp(export_format, "json"))
                export_json(enclosure_path, slots, count);
            else
                export_csv(slots, count);
            break;
        }
        render(enclosure_path, slots, count, refresh_seconds, selected_bay);
        if (once)
            break;

        time_t refresh_at = time(NULL) + refresh_seconds;
        while (!stop_requested) {
            struct pollfd input = {
                .fd = STDIN_FILENO,
                .events = POLLIN
            };
            time_t now = time(NULL);
            int remaining_ms;
            int result;

            if (resize_requested) {
                resize_requested = 0;
                render(enclosure_path, slots, count, refresh_seconds,
                       selected_bay);
                continue;
            }
            if (now >= refresh_at)
                break;
            remaining_ms = (int)(refresh_at - now) * 1000;
            result = poll(&input, 1, remaining_ms);

            if (resize_requested) {
                resize_requested = 0;
                render(enclosure_path, slots, count, refresh_seconds,
                       selected_bay);
                continue;
            }
            if (result > 0 && (input.revents & POLLIN)) {
                char key;

                if (read(STDIN_FILENO, &key, 1) != 1)
                    continue;
                if (key == 'q' || key == 'Q') {
                    stop_requested = 1;
                    break;
                }
                if (key == 'r' || key == 'R')
                    break;
                if (key == 'h' || key == 'H') {
                    show_hardware_panel = !show_hardware_panel;
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                    continue;
                }
                if (show_hardware_panel &&
                    key != 'n' && key != 'N')
                    continue;
                if (key == 27) {
                    int delta = read_arrow_delta();

                    if (delta) {
                        if (selected_bay <= 0)
                            selected_bay = 1;
                        else {
                            selected_bay += delta;
                            if (selected_bay < 1)
                                selected_bay = 1;
                            if (selected_bay > count)
                                selected_bay = count;
                        }
                        detail_events[0] = '\0';
                        show_detail_events = false;
                        show_drive_details = true;
                        show_replacement_workflow = false;
                        render(enclosure_path, slots, count, refresh_seconds,
                               selected_bay);
                    }
                    continue;
                }
                if (key == 'i' || key == 'I') {
                    int bay = prompt_for_bay(count);

                    if (bay > 0) {
                        selected_bay = bay;
                        detail_events[0] = '\0';
                        show_detail_events = false;
                        show_drive_details = true;
                        show_replacement_workflow = false;
                    }
                    if (resize_requested)
                        resize_requested = 0;
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                }
                if (key == 'd' || key == 'D') {
                    if (selected_bay > 0)
                        show_drive_details = !show_drive_details;
                    else
                        snprintf(runtime_warning, sizeof(runtime_warning),
                                 "Select a bay before showing drive details");
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                }
                if (key == 'a' || key == 'A') {
                    show_alerts = !show_alerts;
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                }
                if (key == 'f' || key == 'F') {
                    filter_problems = !filter_problems;
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                }
                if (key == 's' || key == 'S') {
                    sort_mode = (sort_mode + 1) % 3;
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                }
                if (key == 'l' || key == 'L' ||
                    key == 't' || key == 'T' ||
                    key == 'p' || key == 'P') {
                    const struct slot *selected;

                    if (selected_bay <= 0)
                        selected_bay = prompt_for_bay(count);
                    if (selected_bay > 0)
                        show_drive_details = true;
                    selected = find_bay(slots, count, selected_bay);
                    if (selected && (key == 'p' || key == 'P')) {
                        toggle_slot_power(enclosure_path, selected);
                        break;
                    }
                    if (selected && selected->device[0]) {
                        if (key == 'l' || key == 'L')
                            toggle_locate(enclosure_path, selected);
                        else
                            start_smart_test(selected);
                        break;
                    }
                    snprintf(runtime_warning, sizeof(runtime_warning),
                             "Select an occupied bay before using this action");
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                }
                if (key == 'e' || key == 'E') {
                    const struct slot *selected =
                        find_bay(slots, count, selected_bay);

                    if (show_detail_events) {
                        show_detail_events = false;
                    } else if (selected && selected->device[0]) {
                        load_recent_events(selected);
                        show_detail_events = true;
                        show_drive_details = true;
                    } else {
                        snprintf(runtime_warning, sizeof(runtime_warning),
                                 "Select an occupied bay to view events");
                    }
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                }
                if (key == 'w' || key == 'W') {
                    if (selected_bay > 0)
                        show_replacement_workflow =
                            !show_replacement_workflow;
                    else
                        snprintf(runtime_warning, sizeof(runtime_warning),
                                 "Select a bay to view replacement steps");
                    if (selected_bay > 0)
                        show_drive_details = true;
                    render(enclosure_path, slots, count, refresh_seconds,
                           selected_bay);
                }
                if (key == 'n' || key == 'N') {
                    if (enclosure_count > 1) {
                        enclosure_index =
                            (enclosure_index + 1) % enclosure_count;
                        snprintf(enclosure_path, sizeof(enclosure_path), "%s",
                                 enclosure_paths[enclosure_index]);
                        selected_bay = 0;
                        detail_events[0] = '\0';
                        show_detail_events = false;
                        show_drive_details = false;
                        show_replacement_workflow = false;
                        break;
                    } else {
                        snprintf(runtime_warning, sizeof(runtime_warning),
                                 "No additional populated enclosure detected");
                        render(enclosure_path, slots, count, refresh_seconds,
                               selected_bay);
                    }
                }
            }
        }
    } while (!stop_requested);

    return EXIT_SUCCESS;
}
