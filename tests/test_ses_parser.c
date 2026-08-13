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
                             sizeof(synthetic_additional_status_page),
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page));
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
    CHECK(result.has_threshold_page);
    CHECK(result.threshold_generation_code == 1U);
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
    CHECK(result.temperature_elements[0].thresholds_valid);
    CHECK(result.temperature_elements[0].high_critical_celsius == 42);
    CHECK(result.temperature_elements[0].high_warning_celsius == 40);
    CHECK(result.temperature_elements[0].low_warning_celsius == 5);
    CHECK(result.temperature_elements[0].low_critical_celsius == 3);
    CHECK(result.temperature_elements[1].thresholds_valid);
    CHECK(result.temperature_elements[1].high_critical_valid);
    CHECK(result.temperature_elements[1].high_warning_valid);
    CHECK(result.temperature_elements[1].low_warning_valid);
    CHECK(!result.temperature_elements[1].low_critical_valid);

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
                             NULL, 0U, NULL, 0U);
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
                             sizeof(synthetic_additional_status_page),
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page));
    CHECK(error == SES_PARSER_ERR_TRUNCATED);

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page),
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page) - 1U);
    CHECK(error == SES_PARSER_ERR_TRUNCATED);

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page) - 1U,
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page),
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page));
    CHECK(error == SES_PARSER_ERR_TRUNCATED);

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page) - 1U,
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page),
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page));
    CHECK(error == SES_PARSER_ERR_TRUNCATED);

    error = ses_parser_parse(&result, synthetic_configuration_page,
                             sizeof(synthetic_configuration_page),
                             synthetic_status_page,
                             sizeof(synthetic_status_page),
                             synthetic_descriptor_page,
                             sizeof(synthetic_descriptor_page),
                             synthetic_additional_status_page,
                             sizeof(synthetic_additional_status_page) - 1U,
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page));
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
                             sizeof(synthetic_additional_status_page),
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page));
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
                             sizeof(synthetic_additional_status_page),
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page));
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
                             sizeof(malformed_additional),
                             synthetic_threshold_page,
                             sizeof(synthetic_threshold_page));
    CHECK(error == SES_PARSER_ERR_MALFORMED);

    return true;
}

static bool test_component_elements(void)
{
    static const uint8_t configuration[] = {
        0x01, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x06, 0x08,
        0x50, 0x05, 0x0c, 0xc1, 0x02, 0x05, 0x0b, 0xbf,
        0x02, 0x01, 0x00, 0x00,
        0x03, 0x01, 0x00, 0x00,
        0x07, 0x01, 0x00, 0x00,
        0x12, 0x01, 0x00, 0x00,
        0x13, 0x01, 0x00, 0x00,
        0x19, 0x01, 0x00, 0x00,
    };
    static const uint8_t status[] = {
        0x02, 0x07, 0x00, 0x34, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x01, 0xc0, 0x0e, 0xff,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x51, 0xf1,
        0x00, 0x00, 0x00, 0x00, 0x03, 0xc0, 0x01, 0x80,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x4f, 0x02, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x4a, 0x02, 0x3e,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x19, 0xff, 0xe0,
    };
    struct ses_parser_result result;
    enum ses_parser_error error;
    const struct ses_parser_component_element *element;

    error = ses_parser_parse(&result, configuration, sizeof(configuration),
                             status, sizeof(status), NULL, 0U, NULL, 0U,
                             NULL, 0U);
    CHECK(error == SES_PARSER_OK);
    CHECK(result.enclosure_logical_identifier ==
          UINT64_C(0x50050cc102050bbf));
    CHECK(result.noncritical && result.critical && result.unrecoverable);
    CHECK(!result.invalid_operation && !result.information);
    CHECK(result.component_element_count == 6U);

    element = &result.component_elements[0];
    CHECK(element->element_type == SES_COMPONENT_POWER_SUPPLY);
    CHECK(element->identify && element->do_not_remove && element->hot_swap);
    CHECK(element->fail && element->requested_on && element->off);
    CHECK(element->dc_overvoltage && element->dc_undervoltage);
    CHECK(element->dc_overcurrent && element->overtemperature_failure);
    CHECK(element->temperature_warning && element->ac_failure);
    CHECK(element->dc_failure);

    element = &result.component_elements[1];
    CHECK(element->element_type == SES_COMPONENT_COOLING);
    CHECK(element->value_valid && element->value == 3370);

    element = &result.component_elements[2];
    CHECK(element->element_type == SES_COMPONENT_CONTROLLER);
    CHECK(element->is_fault && element->fail && element->report);
    CHECK(element->hot_swap);

    element = &result.component_elements[3];
    CHECK(element->element_type == SES_COMPONENT_VOLTAGE);
    CHECK(element->value_valid && element->value == 515);
    CHECK(element->fail && element->warning_over &&
          element->warning_under && element->critical_over &&
          element->critical_under);

    element = &result.component_elements[4];
    CHECK(element->element_type == SES_COMPONENT_CURRENT);
    CHECK(element->value_valid && element->value == 574);
    CHECK(element->fail && element->warning_over &&
          element->critical_over);

    element = &result.component_elements[5];
    CHECK(element->element_type == SES_COMPONENT_SAS_CONNECTOR);
    CHECK(element->connector_type == 0x19U);
    CHECK(element->connector_physical_link == 0xffU);
    CHECK(element->mated && element->fail &&
          element->connector_overcurrent);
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

static bool test_merge_sas_connectors(void)
{
    struct ses_parser_result destination = {0};
    struct ses_parser_result source = {0};
    struct ses_parser_component_element *element;

    destination.component_element_count = 2U;
    element = &destination.component_elements[0];
    element->element_type = SES_COMPONENT_SAS_CONNECTOR;
    element->element_index = 0U;
    element->ordinal = 0U;
    element->status_code = SES_ELEMENT_STATUS_OK;
    element->installed = true;
    strcpy(element->status_name, "OK");
    element = &destination.component_elements[1];
    element->element_type = SES_COMPONENT_SAS_CONNECTOR;
    element->element_index = 1U;
    element->ordinal = 1U;
    element->status_code = SES_ELEMENT_STATUS_NOT_INSTALLED;
    strcpy(element->status_name, "Not installed");

    source.component_element_count = 2U;
    element = &source.component_elements[0];
    element->element_type = SES_COMPONENT_SAS_CONNECTOR;
    element->element_index = 0U;
    element->installed = false;
    element = &source.component_elements[1];
    element->element_type = SES_COMPONENT_SAS_CONNECTOR;
    element->element_index = 1U;
    element->status_code = SES_ELEMENT_STATUS_NONCRITICAL;
    element->installed = true;
    element->is_fault = true;
    element->connector_type = 0x04U;
    element->connector_physical_link = 0xffU;
    strcpy(element->status_name, "Noncritical");
    strcpy(element->descriptor, "WN=500605B008917990;");

    CHECK(ses_parser_merge_sas_connectors(&destination, &source) == 1U);
    element = &destination.component_elements[1];
    CHECK(element->installed);
    CHECK(element->is_fault);
    CHECK(element->ordinal == 1U);
    CHECK(element->connector_type == 0x04U);
    CHECK(strcmp(element->descriptor, "WN=500605B008917990;") == 0);
    CHECK(destination.aggregates.fault_count == 1);
    CHECK(ses_parser_merge_sas_connectors(&destination, &source) == 0U);
    CHECK(destination.aggregates.fault_count == 1);
    return true;
}

int main(void)
{
    if (!test_live_fixture() || !test_without_descriptor_page() ||
        !test_truncated_pages() || !test_malformed_pages() ||
        !test_component_elements() || !test_merge_sas_connectors() ||
        !test_helper_lookups())
        return 1;
    puts("test_ses_parser: ok");
    return 0;
}
