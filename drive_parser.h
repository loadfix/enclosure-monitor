#ifndef DRIVE_PARSER_H
#define DRIVE_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct em_ata_selftest_result {
    bool present;
    unsigned result;
    unsigned remaining_percent;
    unsigned power_on_hours;
    uint32_t failing_lba;
};

struct em_sas_phy_result {
    long link_rate_mbps;
    uint32_t invalid_dwords;
    uint32_t disparity_errors;
    uint32_t loss_sync;
    uint32_t phy_resets;
};

#define EM_MAX_SAS_PORTS 8

struct em_sas_port {
    unsigned relative_target_port;
    long link_rate_mbps;
    uint64_t sas_address;
    uint64_t attached_sas_address;
    unsigned attached_phy_identifier;
    uint32_t invalid_dwords;
    uint32_t disparity_errors;
    uint32_t loss_sync;
    uint32_t phy_resets;
};

struct em_sas_port_result {
    size_t count;
    struct em_sas_port ports[EM_MAX_SAS_PORTS];
};

struct em_background_scan_result {
    bool present;
    uint32_t accumulated_power_on_minutes;
    unsigned status;
    uint16_t scans_performed;
    uint16_t progress_raw;
    uint16_t medium_scans_performed;
};

uint64_t em_ata_raw_value(const uint8_t raw[6]);
uint64_t em_scsi_parameter_value(const uint8_t *data, size_t size,
                                 unsigned wanted_parameter);
uint64_t em_read_be64(const uint8_t data[8]);
bool em_parse_ata_selftest(const uint8_t *page, size_t size,
                           struct em_ata_selftest_result *result);
bool em_parse_sas_phy_log(const uint8_t *page, size_t size,
                          struct em_sas_phy_result *result);
bool em_parse_sas_ports(const uint8_t *page, size_t size,
                        struct em_sas_port_result *result);
bool em_parse_background_scan(const uint8_t *page, size_t size,
                              struct em_background_scan_result *result);

#endif
