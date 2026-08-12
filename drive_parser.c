#include "drive_parser.h"

#include <limits.h>
#include <string.h>

uint64_t em_ata_raw_value(const uint8_t raw[6])
{
    uint64_t value = 0;

    for (int i = 5; i >= 0; i--)
        value = (value << 8) | raw[i];
    return value;
}

uint64_t em_scsi_parameter_value(const uint8_t *data, size_t size,
                                 unsigned wanted_parameter)
{
    size_t page_length;
    size_t offset = 4;
    size_t end;

    if (!data || size < 4)
        return UINT64_MAX;
    page_length = ((size_t)data[2] << 8) | data[3];
    end = page_length + 4;
    if (end > size)
        end = size;
    while (offset + 4 <= end) {
        unsigned parameter =
            ((unsigned)data[offset] << 8) | data[offset + 1];
        size_t length = data[offset + 3];
        uint64_t value = 0;

        if (offset + 4 + length > end)
            break;
        if (parameter == wanted_parameter && length <= 8) {
            for (size_t i = 0; i < length; i++)
                value = (value << 8) | data[offset + 4 + i];
            return value;
        }
        offset += 4 + length;
    }
    return UINT64_MAX;
}

uint64_t em_read_be64(const uint8_t data[8])
{
    uint64_t value = 0;

    for (int i = 0; i < 8; i++)
        value = (value << 8) | data[i];
    return value;
}

bool em_parse_ata_selftest(const uint8_t *page, size_t size,
                           struct em_ata_selftest_result *result)
{
    const uint8_t *entry;

    if (!page || !result || size < 11)
        return false;
    memset(result, 0, sizeof(*result));
    entry = page + 2;
    if (entry[0] == 0)
        return true;
    result->present = true;
    result->result = entry[1] >> 4;
    result->remaining_percent = (entry[1] & 0x0f) * 10;
    result->power_on_hours = entry[2] | ((unsigned)entry[3] << 8);
    result->failing_lba =
        entry[5] | ((uint32_t)entry[6] << 8) |
        ((uint32_t)entry[7] << 16) | ((uint32_t)entry[8] << 24);
    return true;
}

bool em_parse_sas_phy_log(const uint8_t *page, size_t size,
                          struct em_sas_phy_result *result)
{
    static const long rates[] = {
        [8] = 1500, [9] = 3000, [10] = 6000,
        [11] = 12000, [12] = 22500
    };
    unsigned rate;

    if (!page || !result || size < 56 || page[7] < 48)
        return false;
    memset(result, 0, sizeof(*result));
    result->link_rate_mbps = -1;
    rate = page[17] & 0x0f;
    if (rate < sizeof(rates) / sizeof(rates[0]) && rates[rate] > 0)
        result->link_rate_mbps = rates[rate];
#define READ_BE32(offset) \
    (((uint32_t)page[(offset)] << 24) | \
     ((uint32_t)page[(offset) + 1] << 16) | \
     ((uint32_t)page[(offset) + 2] << 8) | page[(offset) + 3])
    result->invalid_dwords = READ_BE32(40);
    result->disparity_errors = READ_BE32(44);
    result->loss_sync = READ_BE32(48);
    result->phy_resets = READ_BE32(52);
#undef READ_BE32
    return true;
}
