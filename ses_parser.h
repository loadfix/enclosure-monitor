#ifndef SES_PARSER_H
#define SES_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SES_PARSER_MAX_TEMPERATURE_ELEMENTS 128
#define SES_PARSER_MAX_EXPANDER_ELEMENTS 16
#define SES_PARSER_MAX_COMPONENT_ELEMENTS 128
#define SES_PARSER_TEXT_LEN 128
#define SES_PARSER_STATUS_NAME_LEN 24

enum ses_parser_error {
    SES_PARSER_OK = 0,
    SES_PARSER_ERR_ARGUMENT,
    SES_PARSER_ERR_PAGE_CODE,
    SES_PARSER_ERR_TRUNCATED,
    SES_PARSER_ERR_MALFORMED,
    SES_PARSER_ERR_BOUNDS
};

enum ses_element_status_code {
    SES_ELEMENT_STATUS_UNSUPPORTED = 0x00,
    SES_ELEMENT_STATUS_OK = 0x01,
    SES_ELEMENT_STATUS_CRITICAL = 0x02,
    SES_ELEMENT_STATUS_NONCRITICAL = 0x03,
    SES_ELEMENT_STATUS_UNRECOVERABLE = 0x04,
    SES_ELEMENT_STATUS_NOT_INSTALLED = 0x05,
    SES_ELEMENT_STATUS_UNKNOWN = 0x06,
    SES_ELEMENT_STATUS_NOT_AVAILABLE = 0x07
};

enum ses_component_type {
    SES_COMPONENT_POWER_SUPPLY = 0x02,
    SES_COMPONENT_COOLING = 0x03,
    SES_COMPONENT_AUDIBLE_ALARM = 0x06,
    SES_COMPONENT_CONTROLLER = 0x07,
    SES_COMPONENT_ENCLOSURE = 0x0e,
    SES_COMPONENT_VOLTAGE = 0x12,
    SES_COMPONENT_CURRENT = 0x13,
    SES_COMPONENT_SAS_CONNECTOR = 0x19
};

struct ses_parser_temperature_element {
    size_t header_index;
    size_t element_index;
    size_t ordinal;
    uint8_t subenclosure_id;
    uint8_t status_code;
    char status_name[SES_PARSER_STATUS_NAME_LEN];
    char descriptor[SES_PARSER_TEXT_LEN];
    bool has_descriptor;
    bool descriptor_truncated;
    char name[SES_PARSER_TEXT_LEN];
    bool installed;
    bool is_fault;
    bool temperature_valid;
    int temperature_celsius;
    bool ot_failure;
    bool ot_warning;
    bool ut_failure;
    bool ut_warning;
    bool thresholds_valid;
    bool high_critical_valid;
    bool high_warning_valid;
    bool low_warning_valid;
    bool low_critical_valid;
    int high_critical_celsius;
    int high_warning_celsius;
    int low_warning_celsius;
    int low_critical_celsius;
};

struct ses_parser_temperature_summary {
    uint8_t overall_status_code;
    char overall_status_name[SES_PARSER_STATUS_NAME_LEN];
    int element_count;
    int installed_count;
    int ok_count;
    int not_installed_count;
    int fault_count;
};

struct ses_parser_expander_element {
    size_t header_index;
    size_t element_index;
    size_t global_element_index;
    size_t ordinal;
    uint8_t subenclosure_id;
    uint8_t status_code;
    char status_name[SES_PARSER_STATUS_NAME_LEN];
    char descriptor[SES_PARSER_TEXT_LEN];
    bool has_descriptor;
    bool descriptor_truncated;
    char name[SES_PARSER_TEXT_LEN];
    bool installed;
    bool is_fault;
    bool additional_status_valid;
    unsigned phy_count;
    uint64_t sas_address;
};

struct ses_parser_component_element {
    uint8_t element_type;
    size_t header_index;
    size_t element_index;
    size_t ordinal;
    uint8_t subenclosure_id;
    uint8_t status_code;
    char status_name[SES_PARSER_STATUS_NAME_LEN];
    char descriptor[SES_PARSER_TEXT_LEN];
    bool has_descriptor;
    bool descriptor_truncated;
    char name[SES_PARSER_TEXT_LEN];
    bool installed;
    bool is_fault;
    bool identify;
    bool do_not_remove;
    bool hot_swap;
    bool fail;
    bool requested_on;
    bool off;
    bool overtemperature_failure;
    bool temperature_warning;
    bool ac_failure;
    bool dc_failure;
    bool dc_overvoltage;
    bool dc_undervoltage;
    bool dc_overcurrent;
    bool warning_over;
    bool warning_under;
    bool critical_over;
    bool critical_under;
    bool report;
    bool mated;
    bool connector_overcurrent;
    bool value_valid;
    int value;
    unsigned connector_type;
    unsigned connector_physical_link;
};

struct ses_parser_aggregates {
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

struct ses_parser_result {
    uint32_t configuration_generation_code;
    uint32_t status_generation_code;
    uint32_t descriptor_generation_code;
    uint32_t additional_status_generation_code;
    uint32_t threshold_generation_code;
    bool has_descriptor_page;
    bool has_additional_status_page;
    bool has_threshold_page;
    bool invalid_operation;
    bool information;
    bool noncritical;
    bool critical;
    bool unrecoverable;
    uint64_t enclosure_logical_identifier;
    struct ses_parser_aggregates aggregates;
    struct ses_parser_temperature_summary temperatures;
    size_t temperature_element_count;
    struct ses_parser_temperature_element
        temperature_elements[SES_PARSER_MAX_TEMPERATURE_ELEMENTS];
    size_t expander_element_count;
    struct ses_parser_expander_element
        expander_elements[SES_PARSER_MAX_EXPANDER_ELEMENTS];
    size_t component_element_count;
    struct ses_parser_component_element
        component_elements[SES_PARSER_MAX_COMPONENT_ELEMENTS];
};

enum ses_parser_error ses_parser_parse(
    struct ses_parser_result *result,
    const uint8_t *configuration_page, size_t configuration_length,
    const uint8_t *status_page, size_t status_length,
    const uint8_t *descriptor_page, size_t descriptor_length,
    const uint8_t *additional_status_page,
    size_t additional_status_length,
    const uint8_t *threshold_page, size_t threshold_length);

size_t ses_parser_merge_sas_connectors(
    struct ses_parser_result *destination,
    const struct ses_parser_result *source);
const char *ses_parser_error_string(enum ses_parser_error error);
const char *ses_status_code_name(uint8_t status_code);
const char *ses_component_type_name(uint8_t element_type);
bool ses_status_code_is_fault(uint8_t status_code);

#endif
