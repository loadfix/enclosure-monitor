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
    struct em_sas_port_result ports;
    struct em_background_scan_result background;
    uint8_t port_page[108] = {0};
    uint8_t background_page[20] = {
        0x15, 0x00, 0x00, 0x10, 0x00, 0x00, 0x03, 0x0c,
        0x00, 0x00, 0xed, 0x18, 0x00, 0x01, 0x01, 0x70,
        0x49, 0xf9, 0x01, 0x70
    };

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

    port_page[0] = 0x18;
    port_page[3] = 104;
    port_page[5] = 1;
    port_page[7] = 48;
    port_page[8] = 6;
    port_page[17] = 10;
    port_page[20] = 0x50;
    port_page[27] = 0x11;
    port_page[28] = 0x50;
    port_page[35] = 0x22;
    port_page[36] = 20;
    port_page[43] = 1;
    port_page[47] = 2;
    port_page[51] = 3;
    port_page[55] = 4;
    port_page[57] = 2;
    port_page[59] = 48;
    port_page[60] = 6;
    port_page[72] = 0x50;
    port_page[79] = 0x33;
    assert(em_parse_sas_ports(port_page, sizeof(port_page), &ports));
    assert(ports.count == 2);
    assert(ports.ports[0].relative_target_port == 1);
    assert(ports.ports[0].link_rate_mbps == 6000);
    assert(ports.ports[0].sas_address == UINT64_C(0x5000000000000011));
    assert(ports.ports[0].attached_sas_address ==
           UINT64_C(0x5000000000000022));
    assert(ports.ports[0].attached_phy_identifier == 20);
    assert(ports.ports[0].invalid_dwords == 1);
    assert(ports.ports[0].disparity_errors == 2);
    assert(ports.ports[0].loss_sync == 3);
    assert(ports.ports[0].phy_resets == 4);
    assert(ports.ports[1].relative_target_port == 2);
    assert(ports.ports[1].sas_address == UINT64_C(0x5000000000000033));
    assert(ports.ports[1].attached_sas_address == 0);
    assert(!em_parse_sas_ports(port_page, sizeof(port_page) - 1U, &ports));

    assert(em_parse_background_scan(background_page,
                                    sizeof(background_page), &background));
    assert(background.present);
    assert(background.accumulated_power_on_minutes == 60696);
    assert(background.status == 1);
    assert(background.scans_performed == 368);
    assert(background.progress_raw == 0x49f9);
    assert(background.medium_scans_performed == 368);
    assert(!em_parse_background_scan(background_page,
                                     sizeof(background_page) - 1U,
                                     &background));

    return 0;
}
