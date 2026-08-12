#include "ses_parser.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "fixtures/synthetic_live_temperature_fixture.h"

#define CHECK(condition)                                                       \
    do {                                                                       \
        if (!(condition)) {                                                    \
            fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #condition);    \
            return false;                                                      \
        }                                                                      \
    } while (0)

static bool test_live_fixture(void)
{
    static const int expected_temperatures[] = {0, 31, 32, 42, 33, 45, 41};
    struct ses_parser_result result;
    enum ses_parser_error error;
    size_t index;

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page));
    if (error != SES_PARSER_OK) {
        fprintf(stderr, "%s: %s\n", __func__,
                ses_parser_error_string(error));
        return false;
    }

    CHECK(result.has_descriptor_page);
    CHECK(result.configuration_generation_code == 1U);
    CHECK(result.status_generation_code == 1U);
    CHECK(result.descriptor_generation_code == 1U);

    CHECK(result.temperature_element_count == 12U);
    CHECK(result.temperatures.overall_status_code ==
          SES_ELEMENT_STATUS_NONCRITICAL);
    CHECK(strcmp(result.temperatures.overall_status_name, "Noncritical") == 0);
    CHECK(result.temperatures.element_count == 12);
    CHECK(result.temperatures.installed_count == 7);
    CHECK(result.temperatures.ok_count == 6);
    CHECK(result.temperatures.not_installed_count == 5);
    CHECK(result.temperatures.fault_count == 1);

    CHECK(result.aggregates.temperature_total == 7);
    CHECK(result.aggregates.temperature_ok == 6);
    CHECK(result.aggregates.temperature_max == 45);
    CHECK(result.aggregates.fault_count == 1);
    CHECK(result.has_additional_status_page);
    CHECK(result.additional_status_generation_code == 1U);
    CHECK(result.expander_element_count == 2U);
    CHECK(strcmp(result.expander_elements[0].name, "SAS A") == 0);
    CHECK(result.expander_elements[0].status_code ==
          SES_ELEMENT_STATUS_OK);
    CHECK(result.expander_elements[0].global_element_index == 12U);
    CHECK(result.expander_elements[0].additional_status_valid);
    CHECK(result.expander_elements[0].phy_count == 37U);
    CHECK(result.expander_elements[0].sas_address ==
          UINT64_C(0x50050cc11748d0ff));
    CHECK(strcmp(result.expander_elements[1].name, "SAS B") == 0);
    CHECK(result.expander_elements[1].status_code ==
          SES_ELEMENT_STATUS_UNKNOWN);
    CHECK(result.expander_elements[1].additional_status_valid);
    CHECK(result.expander_elements[1].phy_count == 0U);
    CHECK(result.expander_elements[1].sas_address == 0U);

    CHECK(strcmp(result.temperature_elements[0].descriptor, "Ambient") == 0);
    CHECK(strcmp(result.temperature_elements[0].name, "Ambient") == 0);
    CHECK(result.temperature_elements[0].has_descriptor);
    CHECK(result.temperature_elements[0].status_code ==
          SES_ELEMENT_STATUS_UNRECOVERABLE);
    CHECK(strcmp(result.temperature_elements[0].status_name,
                 "Unrecoverable") == 0);
    CHECK(result.temperature_elements[0].installed);
    CHECK(result.temperature_elements[0].is_fault);
    CHECK(result.temperature_elements[0].temperature_valid);
    CHECK(result.temperature_elements[0].temperature_celsius == 0);
    CHECK(result.temperature_elements[0].ut_warning);
    CHECK(result.temperature_elements[0].ut_failure);
    CHECK(!result.temperature_elements[0].ot_warning);
    CHECK(!result.temperature_elements[0].ot_failure);

    for (index = 0U; index < 7U; index++) {
        CHECK(result.temperature_elements[index].installed);
        CHECK(result.temperature_elements[index].temperature_valid);
        CHECK(result.temperature_elements[index].temperature_celsius ==
              expected_temperatures[index]);
    }

    for (index = 7U; index < result.temperature_element_count; index++) {
        CHECK(!result.temperature_elements[index].installed);
        CHECK(!result.temperature_elements[index].temperature_valid);
        CHECK(result.temperature_elements[index].status_code ==
              SES_ELEMENT_STATUS_NOT_INSTALLED);
        CHECK(strcmp(result.temperature_elements[index].status_name,
                     "Not installed") == 0);
    }

    CHECK(strcmp(result.temperature_elements[7].name, "Unused 1") == 0);
    CHECK(strcmp(result.temperature_elements[11].name, "Unused 5") == 0);
    return true;
}

static bool test_without_descriptor_page(void)
{
    struct ses_parser_result result;
    enum ses_parser_error error;

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page), NULL, 0U,
                             NULL, 0U);
    if (error != SES_PARSER_OK) {
        fprintf(stderr, "%s: %s\n", __func__,
                ses_parser_error_string(error));
        return false;
    }

    CHECK(!result.has_descriptor_page);
    CHECK(!result.has_additional_status_page);
    CHECK(!result.temperature_elements[0].has_descriptor);
    CHECK(result.temperature_elements[0].descriptor[0] == '\0');
    CHECK(strcmp(result.temperature_elements[0].name, "Temperature 1") == 0);
    CHECK(strcmp(result.temperature_elements[11].name, "Temperature 12") == 0);
    CHECK(result.aggregates.temperature_total == 7);
    CHECK(result.aggregates.temperature_ok == 6);
    CHECK(result.aggregates.temperature_max == 45);
    return true;
}

static bool test_truncated_pages(void)
{
    struct ses_parser_result result;
    enum ses_parser_error error;

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page) - 1U,
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page));
    CHECK(error == SES_PARSER_ERR_TRUNCATED);

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page) - 1U,
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page));
    CHECK(error == SES_PARSER_ERR_TRUNCATED);

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page) - 1U,
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page));
    CHECK(error == SES_PARSER_ERR_TRUNCATED);

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page) - 1U);
    CHECK(error == SES_PARSER_ERR_TRUNCATED);

    return true;
}

static bool test_malformed_pages(void)
{
    uint8_t malformed_status[sizeof(synthetic_status_page)];
    uint8_t malformed_descriptor[sizeof(synthetic_descriptor_page)];
    uint8_t malformed_additional[
        sizeof(synthetic_additional_status_page)];
    struct ses_parser_result result;
    enum ses_parser_error error;

    memcpy(malformed_status, synthetic_status_page,
           sizeof(malformed_status));
    malformed_status[2] = 0x00;
    malformed_status[3] = 0x34;

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             malformed_status, sizeof(malformed_status),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page));
    CHECK(error == SES_PARSER_ERR_MALFORMED);

    memcpy(malformed_descriptor, synthetic_descriptor_page,
           sizeof(malformed_descriptor));
    malformed_descriptor[14] = 0x01;
    malformed_descriptor[15] = 0x00;

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             malformed_descriptor,
                             sizeof(malformed_descriptor),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page));
    CHECK(error == SES_PARSER_ERR_MALFORMED);

    memcpy(malformed_additional, synthetic_additional_status_page,
           sizeof(malformed_additional));
    malformed_additional[9] = 0xff;
    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             malformed_additional,
                             sizeof(malformed_additional));
    CHECK(error == SES_PARSER_ERR_MALFORMED);

    return true;
}

static bool test_helper_lookups(void)
{
    CHECK(strcmp(ses_status_code_name(SES_ELEMENT_STATUS_CRITICAL),
                 "Critical") == 0);
    CHECK(strcmp(ses_status_code_name(SES_ELEMENT_STATUS_NONCRITICAL),
                 "Noncritical") == 0);
    CHECK(ses_status_code_is_fault(SES_ELEMENT_STATUS_CRITICAL));
    CHECK(!ses_status_code_is_fault(SES_ELEMENT_STATUS_NOT_INSTALLED));
    CHECK(strcmp(ses_parser_error_string(SES_PARSER_ERR_MALFORMED),
                 "malformed page") == 0);
    return true;
}

int main(void)
{
    if (!test_live_fixture() || !test_without_descriptor_page() ||
        !test_truncated_pages() || !test_malformed_pages() ||
        !test_helper_lookups())
        return 1;
    puts("test_ses_parser: ok");
    return 0;
}
