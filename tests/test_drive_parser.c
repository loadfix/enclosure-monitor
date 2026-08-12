#include "../drive_parser.h"

#include <assert.h>
#include <stdint.h>

int main(void)
{
    const uint8_t raw[6] = {1, 2, 3, 4, 5, 6};
    uint8_t parameter_page[16] = {
        0, 0, 0, 8, 0, 6, 0, 4, 0x12, 0x34, 0x56, 0x78
    };
    uint8_t ata_page[512] = {0};
    uint8_t sas_page[64] = {0};
    struct em_ata_selftest_result ata;
    struct em_sas_phy_result sas;

    assert(em_ata_raw_value(raw) == UINT64_C(0x060504030201));
    assert(em_scsi_parameter_value(parameter_page,
                                   sizeof(parameter_page), 6) ==
           UINT64_C(0x12345678));
    assert(em_scsi_parameter_value(parameter_page, 7, 6) == UINT64_MAX);

    ata_page[2] = 1;
    ata_page[3] = 0x62;
    ata_page[4] = 0x34;
    ata_page[5] = 0x12;
    ata_page[7] = 0x78;
    ata_page[8] = 0x56;
    ata_page[9] = 0x34;
    ata_page[10] = 0x12;
    assert(em_parse_ata_selftest(ata_page, sizeof(ata_page), &ata));
    assert(ata.present && ata.result == 6 && ata.remaining_percent == 20);
    assert(ata.power_on_hours == 0x1234);
    assert(ata.failing_lba == UINT32_C(0x12345678));
    assert(!em_parse_ata_selftest(ata_page, 10, &ata));

    sas_page[7] = 48;
    sas_page[17] = 10;
    sas_page[43] = 1;
    sas_page[47] = 2;
    sas_page[51] = 3;
    sas_page[55] = 4;
    assert(em_parse_sas_phy_log(sas_page, sizeof(sas_page), &sas));
    assert(sas.link_rate_mbps == 6000);
    assert(sas.invalid_dwords == 1 && sas.disparity_errors == 2);
    assert(sas.loss_sync == 3 && sas.phy_resets == 4);
    assert(!em_parse_sas_phy_log(sas_page, 55, &sas));

    return 0;
}
