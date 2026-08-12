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

uint64_t em_ata_raw_value(const uint8_t raw[6]);
uint64_t em_scsi_parameter_value(const uint8_t *data, size_t size,
                                 unsigned wanted_parameter);
uint64_t em_read_be64(const uint8_t data[8]);
bool em_parse_ata_selftest(const uint8_t *page, size_t size,
                           struct em_ata_selftest_result *result);
bool em_parse_sas_phy_log(const uint8_t *page, size_t size,
                          struct em_sas_phy_result *result);

#endif
