#include "ses_parser.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#define SES_ELEMENT_TYPE_POWER_SUPPLY 0x02U
#define SES_ELEMENT_TYPE_COOLING 0x03U
#define SES_ELEMENT_TYPE_TEMPERATURE 0x04U
#define SES_ELEMENT_TYPE_VOLTAGE 0x12U
#define SES_ELEMENT_TYPE_CURRENT 0x13U
#define SES_ELEMENT_TYPE_SAS_EXPANDER 0x18U
#define SES_PARSER_MAX_TYPE_HEADERS 128

struct ses_type_header {
    uint8_t type;
    uint8_t count;
    uint8_t subenclosure_id;
};

static uint16_t ses_be16(const uint8_t *bytes)
{
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static uint32_t ses_be32(const uint8_t *bytes)
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

static uint64_t ses_be64(const uint8_t *bytes)
{
    uint64_t value = 0;

    for (size_t index = 0; index < 8U; index++)
        value = (value << 8) | bytes[index];
    return value;
}

static void ses_copy_c_string(char *destination, size_t destination_size,
                              const char *source)
{
    size_t index;

    if (destination_size == 0U)
        return;
    for (index = 0U; index + 1U < destination_size &&
                     source[index] != '\0';
         index++)
        destination[index] = source[index];
    destination[index] = '\0';
}

static void ses_copy_status_name(char *destination, size_t destination_size,
                                 uint8_t status_code)
{
    ses_copy_c_string(destination, destination_size,
                      ses_status_code_name(status_code));
}

static void ses_set_default_temperature_name(
    struct ses_parser_temperature_element *element)
{
    (void)snprintf(element->name, sizeof(element->name), "Temperature %zu",
                   element->ordinal + 1U);
}

static bool ses_is_component_type(uint8_t type)
{
    switch (type) {
    case SES_COMPONENT_POWER_SUPPLY:
    case SES_COMPONENT_COOLING:
    case SES_COMPONENT_AUDIBLE_ALARM:
    case SES_COMPONENT_CONTROLLER:
    case SES_COMPONENT_ENCLOSURE:
    case SES_COMPONENT_VOLTAGE:
    case SES_COMPONENT_CURRENT:
    case SES_COMPONENT_SAS_CONNECTOR:
        return true;
    default:
        return false;
    }
}

static void ses_set_default_component_name(
    struct ses_parser_component_element *element)
{
    (void)snprintf(element->name, sizeof(element->name), "%s %zu",
                   ses_component_type_name(element->element_type),
                   element->element_index + 1U);
}

static bool ses_set_name_from_descriptor(char *name, size_t name_size,
                                         const char *descriptor)
{
    const char *start = descriptor;
    const char *end;
    size_t length;

    if (strncmp(start, "NM=", 3U) == 0)
        start += 3;
    end = strchr(start, ';');
    if (end == NULL)
        end = start + strlen(start);
    while (end > start && end[-1] == ' ')
        end--;
    length = (size_t)(end - start);
    if (length >= name_size)
        length = name_size - 1U;
    memcpy(name, start, length);
    name[length] = '\0';
    if (strcmp(name, "NO_NAME") == 0) {
        start = strstr(descriptor, "LO=");
        if (start != NULL) {
            start += 3;
            end = strchr(start, ';');
            if (end == NULL)
                end = start + strlen(start);
            while (end > start && end[-1] == ' ')
                end--;
            length = (size_t)(end - start);
            if (length >= name_size)
                length = name_size - 1U;
            memcpy(name, start, length);
            name[length] = '\0';
        }
    }
    return name[0] != '\0';
}

static void ses_set_default_expander_name(
    struct ses_parser_expander_element *element)
{
    (void)snprintf(element->name, sizeof(element->name), "SAS module %zu",
                   element->ordinal + 1U);
}

static void ses_copy_trimmed_text(char *destination, size_t destination_size,
                                  const uint8_t *source, size_t source_length,
                                  bool *truncated)
{
    size_t end;
    size_t index;
    size_t written;

    if (truncated != NULL)
        *truncated = false;
    if (destination_size == 0U)
        return;

    end = source_length;
    while (end > 0U &&
           (source[end - 1U] == 0U || source[end - 1U] == ' '))
        end--;

    written = 0U;
    for (index = 0U; index < end; index++) {
        unsigned char byte = source[index];

        if (byte == 0U)
            break;
        if (written + 1U >= destination_size) {
            if (truncated != NULL)
                *truncated = true;
            break;
        }
        destination[written++] =
            (byte >= 32U && byte <= 126U) ? (char)byte : '?';
    }
    destination[written] = '\0';
}

static unsigned ses_status_rank(uint8_t status_code)
{
    switch (status_code) {
    case SES_ELEMENT_STATUS_UNRECOVERABLE:
        return 4U;
    case SES_ELEMENT_STATUS_CRITICAL:
        return 3U;
    case SES_ELEMENT_STATUS_NONCRITICAL:
        return 2U;
    case SES_ELEMENT_STATUS_OK:
        return 1U;
    default:
        return 0U;
    }
}

static enum ses_parser_error ses_validate_page(
    const uint8_t *page, size_t page_length, uint8_t expected_page_code,
    size_t *declared_length, uint32_t *generation_code)
{
    size_t total_length;

    if (page == NULL || declared_length == NULL || generation_code == NULL)
        return SES_PARSER_ERR_ARGUMENT;
    if (page_length < 8U)
        return SES_PARSER_ERR_TRUNCATED;
    if (page[0] != expected_page_code)
        return SES_PARSER_ERR_PAGE_CODE;

    total_length = (size_t)ses_be16(page + 2) + 4U;
    if (total_length < 8U)
        return SES_PARSER_ERR_MALFORMED;
    if (total_length > page_length)
        return SES_PARSER_ERR_TRUNCATED;

    *declared_length = total_length;
    *generation_code = ses_be32(page + 4);
    return SES_PARSER_OK;
}

static enum ses_parser_error ses_parse_configuration(
    const uint8_t *page, size_t page_length,
    struct ses_type_header headers[SES_PARSER_MAX_TYPE_HEADERS],
    size_t *header_count, uint32_t *generation_code,
    uint64_t *logical_identifier)
{
    enum ses_parser_error error;
    size_t declared_length;
    size_t subenclosure_count;
    size_t offset;
    size_t parsed_headers;
    size_t type_text_length;
    size_t index;

    error = ses_validate_page(page, page_length, 0x01U, &declared_length,
                              generation_code);
    if (error != SES_PARSER_OK)
        return error;

    subenclosure_count = (size_t)page[1] + 1U;
    offset = 8U;
    parsed_headers = 0U;

    for (index = 0U; index < subenclosure_count; index++) {
        size_t descriptor_length;
        size_t next_offset;
        size_t additional_headers;

        if (offset + 4U > declared_length)
            return SES_PARSER_ERR_MALFORMED;

        descriptor_length = (size_t)page[offset + 3U];
        next_offset = offset + 4U;
        if (descriptor_length > declared_length - next_offset)
            return SES_PARSER_ERR_MALFORMED;

        additional_headers = (size_t)page[offset + 2U];
        if (additional_headers >
            (size_t)SES_PARSER_MAX_TYPE_HEADERS - parsed_headers)
            return SES_PARSER_ERR_BOUNDS;

        parsed_headers += additional_headers;
        if (index == 0U && descriptor_length >= 8U)
            *logical_identifier = ses_be64(page + next_offset);
        offset = next_offset + descriptor_length;
    }

    if (parsed_headers > (declared_length - offset) / 4U)
        return SES_PARSER_ERR_MALFORMED;

    type_text_length = 0U;
    for (index = 0U; index < parsed_headers; index++) {
        headers[index].type = page[offset];
        headers[index].count = page[offset + 1U];
        headers[index].subenclosure_id = page[offset + 2U];
        type_text_length += (size_t)page[offset + 3U];
        offset += 4U;
    }
    if (type_text_length != declared_length - offset)
        return SES_PARSER_ERR_MALFORMED;

    *header_count = parsed_headers;
    return SES_PARSER_OK;
}

static void ses_update_temperature_summary(
    struct ses_parser_result *result,
    const struct ses_type_header *header,
    size_t header_index, size_t element_index, const uint8_t *entry)
{
    struct ses_parser_temperature_element *element;
    uint8_t status_code;
    int raw_temperature;
    int temperature_celsius;

    element = &result->temperature_elements[result->temperature_element_count];
    memset(element, 0, sizeof(*element));

    status_code = (uint8_t)(entry[0] & 0x0fU);
    raw_temperature = (int)entry[2];
    temperature_celsius = raw_temperature - 20;

    element->header_index = header_index;
    element->element_index = element_index;
    element->ordinal = result->temperature_element_count;
    element->subenclosure_id = header->subenclosure_id;
    element->status_code = status_code;
    ses_copy_status_name(element->status_name, sizeof(element->status_name),
                         status_code);
    element->installed = status_code != SES_ELEMENT_STATUS_NOT_INSTALLED;
    element->is_fault = ses_status_code_is_fault(status_code);
    element->temperature_valid = element->installed && raw_temperature != 0;
    element->temperature_celsius =
        element->temperature_valid ? temperature_celsius : 0;
    element->ut_warning = (entry[3] & 0x01U) != 0U;
    element->ut_failure = (entry[3] & 0x02U) != 0U;
    element->ot_warning = (entry[3] & 0x04U) != 0U;
    element->ot_failure = (entry[3] & 0x08U) != 0U;
    ses_set_default_temperature_name(element);

    result->temperatures.element_count++;
    if (element->installed) {
        result->temperatures.installed_count++;
        result->aggregates.temperature_total++;
        if (status_code == SES_ELEMENT_STATUS_OK) {
            result->temperatures.ok_count++;
            result->aggregates.temperature_ok++;
        }
        if (element->is_fault)
            result->temperatures.fault_count++;
        if (element->temperature_valid &&
            temperature_celsius > result->aggregates.temperature_max)
            result->aggregates.temperature_max = temperature_celsius;
    } else {
        result->temperatures.not_installed_count++;
    }

    result->temperature_element_count++;
}

static enum ses_parser_error ses_add_component(
    struct ses_parser_result *result, const struct ses_type_header *header,
    size_t header_index, size_t element_index, const uint8_t *entry)
{
    struct ses_parser_component_element *element;
    uint8_t type = header->type;

    if (result->component_element_count >=
        SES_PARSER_MAX_COMPONENT_ELEMENTS)
        return SES_PARSER_ERR_BOUNDS;
    element = &result->component_elements[
        result->component_element_count];
    memset(element, 0, sizeof(*element));
    element->element_type = type;
    element->header_index = header_index;
    element->element_index = element_index;
    element->ordinal = result->component_element_count;
    element->subenclosure_id = header->subenclosure_id;
    element->status_code = (uint8_t)(entry[0] & 0x0fU);
    ses_copy_status_name(element->status_name, sizeof(element->status_name),
                         element->status_code);
    element->installed =
        element->status_code != SES_ELEMENT_STATUS_NOT_INSTALLED;
    element->is_fault = ses_status_code_is_fault(element->status_code);
    element->identify = (entry[1] & 0x80U) != 0U;
    ses_set_default_component_name(element);

    switch (type) {
    case SES_COMPONENT_POWER_SUPPLY:
        element->do_not_remove = (entry[1] & 0x40U) != 0U;
        element->dc_overvoltage = (entry[2] & 0x08U) != 0U;
        element->dc_undervoltage = (entry[2] & 0x04U) != 0U;
        element->dc_overcurrent = (entry[2] & 0x02U) != 0U;
        element->hot_swap = (entry[3] & 0x80U) != 0U;
        element->fail = (entry[3] & 0x40U) != 0U;
        element->requested_on = (entry[3] & 0x20U) != 0U;
        element->off = (entry[3] & 0x10U) != 0U;
        element->overtemperature_failure = (entry[3] & 0x08U) != 0U;
        element->temperature_warning = (entry[3] & 0x04U) != 0U;
        element->ac_failure = (entry[3] & 0x02U) != 0U;
        element->dc_failure = (entry[3] & 0x01U) != 0U;
        break;
    case SES_COMPONENT_COOLING: {
        unsigned speed_factor = (entry[1] >> 3) & 0x03U;
        unsigned raw_speed = ((unsigned)(entry[1] & 0x07U) << 8) |
                             entry[2];

        element->do_not_remove = (entry[1] & 0x40U) != 0U;
        element->hot_swap = (entry[3] & 0x80U) != 0U;
        element->fail = (entry[3] & 0x40U) != 0U;
        element->requested_on = (entry[3] & 0x20U) != 0U;
        element->off = (entry[3] & 0x10U) != 0U;
        element->value_valid = element->installed && raw_speed != 0U;
        if (speed_factor == 0U)
            element->value = (int)(raw_speed * 10U);
        else if (speed_factor == 1U)
            element->value = (int)(raw_speed * 10U + 20480U);
        else if (speed_factor == 2U)
            element->value = (int)(raw_speed * 100U);
        else
            element->value_valid = false;
        break;
    }
    case SES_COMPONENT_CONTROLLER:
        element->fail = (entry[1] & 0x40U) != 0U;
        element->do_not_remove = (entry[1] & 0x20U) != 0U;
        element->report = (entry[2] & 0x01U) != 0U;
        element->hot_swap = (entry[3] & 0x80U) != 0U;
        break;
    case SES_COMPONENT_VOLTAGE:
        element->fail = (entry[1] & 0x40U) != 0U;
        element->warning_over = (entry[1] & 0x08U) != 0U;
        element->warning_under = (entry[1] & 0x04U) != 0U;
        element->critical_over = (entry[1] & 0x02U) != 0U;
        element->critical_under = (entry[1] & 0x01U) != 0U;
        element->value_valid = element->installed;
        element->value = (int)ses_be16(entry + 2);
        break;
    case SES_COMPONENT_CURRENT:
        element->fail = (entry[1] & 0x40U) != 0U;
        element->warning_over = (entry[1] & 0x08U) != 0U;
        element->critical_over = (entry[1] & 0x02U) != 0U;
        element->value_valid = element->installed;
        element->value = (int)ses_be16(entry + 2);
        break;
    case SES_COMPONENT_SAS_CONNECTOR:
        element->connector_type = entry[1] & 0x7fU;
        element->connector_physical_link = entry[2];
        element->mated = (entry[3] & 0x80U) != 0U;
        element->fail = (entry[3] & 0x40U) != 0U;
        element->connector_overcurrent = (entry[3] & 0x20U) != 0U;
        break;
    default:
        break;
    }
    result->component_element_count++;
    return SES_PARSER_OK;
}

static enum ses_parser_error ses_parse_status(
    const uint8_t *page, size_t page_length,
    const struct ses_type_header *headers, size_t header_count,
    uint32_t *generation_code, struct ses_parser_result *result)
{
    enum ses_parser_error error;
    size_t declared_length;
    size_t offset;
    size_t header_index;
    size_t global_element_index;
    bool have_temperature_overall;

    error = ses_validate_page(page, page_length, 0x02U, &declared_length,
                              generation_code);
    if (error != SES_PARSER_OK)
        return error;

    result->invalid_operation = (page[1] & 0x10U) != 0U;
    result->information = (page[1] & 0x08U) != 0U;
    result->noncritical = (page[1] & 0x04U) != 0U;
    result->critical = (page[1] & 0x02U) != 0U;
    result->unrecoverable = (page[1] & 0x01U) != 0U;
    offset = 8U;
    have_temperature_overall = false;
    global_element_index = 0U;

    for (header_index = 0U; header_index < header_count; header_index++) {
        const struct ses_type_header *header = &headers[header_index];
        uint8_t overall_status;
        size_t element_index;

        if (offset + 4U > declared_length)
            return SES_PARSER_ERR_MALFORMED;

        overall_status = (uint8_t)(page[offset] & 0x0fU);
        if (header->type == SES_ELEMENT_TYPE_TEMPERATURE) {
            if (!have_temperature_overall ||
                ses_status_rank(overall_status) >
                    ses_status_rank(result->temperatures.overall_status_code)) {
                result->temperatures.overall_status_code = overall_status;
                ses_copy_status_name(
                    result->temperatures.overall_status_name,
                    sizeof(result->temperatures.overall_status_name),
                    overall_status);
            }
            have_temperature_overall = true;
        }
        offset += 4U;

        for (element_index = 0U; element_index < (size_t)header->count;
             element_index++) {
            const uint8_t *entry;
            uint8_t status_code;

            if (offset + 4U > declared_length)
                return SES_PARSER_ERR_MALFORMED;

            entry = page + offset;
            status_code = (uint8_t)(entry[0] & 0x0fU);

            if (ses_status_code_is_fault(status_code))
                result->aggregates.fault_count++;

            switch (header->type) {
            case SES_ELEMENT_TYPE_POWER_SUPPLY:
                if (status_code != SES_ELEMENT_STATUS_NOT_INSTALLED) {
                    result->aggregates.psu_total++;
                    if (status_code == SES_ELEMENT_STATUS_OK)
                        result->aggregates.psu_ok++;
                }
                break;
            case SES_ELEMENT_TYPE_COOLING:
                if (status_code != SES_ELEMENT_STATUS_NOT_INSTALLED) {
                    int rpm;

                    rpm = (((int)(entry[1] & 0x07U) << 8) | entry[2]) * 10;
                    result->aggregates.fan_total++;
                    if (status_code == SES_ELEMENT_STATUS_OK)
                        result->aggregates.fan_ok++;
                    if (rpm > 0 &&
                        (!result->aggregates.fan_min_rpm ||
                         rpm < result->aggregates.fan_min_rpm))
                        result->aggregates.fan_min_rpm = rpm;
                    if (rpm > result->aggregates.fan_max_rpm)
                        result->aggregates.fan_max_rpm = rpm;
                }
                break;
            case SES_ELEMENT_TYPE_TEMPERATURE:
                if (result->temperature_element_count >=
                    SES_PARSER_MAX_TEMPERATURE_ELEMENTS)
                    return SES_PARSER_ERR_BOUNDS;
                ses_update_temperature_summary(result, header, header_index,
                                               element_index, entry);
                break;
            case SES_ELEMENT_TYPE_VOLTAGE:
                if (status_code != SES_ELEMENT_STATUS_NOT_INSTALLED) {
                    result->aggregates.voltage_total++;
                    if (status_code == SES_ELEMENT_STATUS_OK) {
                        int value = (int)ses_be16(entry + 2);

                        if (result->aggregates.voltage_ok == 0) {
                            result->aggregates.voltage_min_centivolts = value;
                            result->aggregates.voltage_max_centivolts = value;
                        }
                        result->aggregates.voltage_ok++;
                        if (value < result->aggregates.voltage_min_centivolts)
                            result->aggregates.voltage_min_centivolts = value;
                        if (value >
                            result->aggregates.voltage_max_centivolts)
                            result->aggregates.voltage_max_centivolts = value;
                    }
                }
                break;
            case SES_ELEMENT_TYPE_CURRENT:
                if (status_code != SES_ELEMENT_STATUS_NOT_INSTALLED) {
                    result->aggregates.current_total++;
                    if (status_code == SES_ELEMENT_STATUS_OK) {
                        int value = (int)ses_be16(entry + 2);

                        if (result->aggregates.current_ok == 0) {
                            result->aggregates.current_min_centiamps = value;
                            result->aggregates.current_max_centiamps = value;
                        }
                        result->aggregates.current_ok++;
                        if (value < result->aggregates.current_min_centiamps)
                            result->aggregates.current_min_centiamps = value;
                        if (value > result->aggregates.current_max_centiamps)
                            result->aggregates.current_max_centiamps = value;
                    }
                }
                break;
            case SES_ELEMENT_TYPE_SAS_EXPANDER: {
                struct ses_parser_expander_element *element;

                if (result->expander_element_count >=
                    SES_PARSER_MAX_EXPANDER_ELEMENTS)
                    return SES_PARSER_ERR_BOUNDS;
                element = &result->expander_elements[
                    result->expander_element_count];
                memset(element, 0, sizeof(*element));
                element->header_index = header_index;
                element->element_index = element_index;
                element->global_element_index = global_element_index;
                element->ordinal = result->expander_element_count;
                element->subenclosure_id = header->subenclosure_id;
                element->status_code = status_code;
                ses_copy_status_name(element->status_name,
                                     sizeof(element->status_name),
                                     status_code);
                element->installed =
                    status_code != SES_ELEMENT_STATUS_NOT_INSTALLED;
                element->is_fault =
                    ses_status_code_is_fault(status_code);
                ses_set_default_expander_name(element);
                result->expander_element_count++;
                break;
            }
            default:
                break;
            }
            if (ses_is_component_type(header->type)) {
                error = ses_add_component(result, header, header_index,
                                          element_index, entry);
                if (error != SES_PARSER_OK)
                    return error;
            }

            offset += 4U;
            global_element_index++;
        }
    }

    if (offset != declared_length)
        return SES_PARSER_ERR_MALFORMED;

    if (!have_temperature_overall)
        ses_copy_status_name(result->temperatures.overall_status_name,
                             sizeof(result->temperatures.overall_status_name),
                             result->temperatures.overall_status_code);

    return SES_PARSER_OK;
}

static enum ses_parser_error ses_parse_descriptors(
    const uint8_t *page, size_t page_length,
    const struct ses_type_header *headers, size_t header_count,
    uint32_t *generation_code, struct ses_parser_result *result)
{
    enum ses_parser_error error;
    size_t declared_length;
    size_t offset;
    size_t header_index;
    size_t temperature_index;
    size_t expander_index;

    error = ses_validate_page(page, page_length, 0x07U, &declared_length,
                              generation_code);
    if (error != SES_PARSER_OK)
        return error;

    offset = 8U;
    temperature_index = 0U;
    expander_index = 0U;

    for (header_index = 0U; header_index < header_count; header_index++) {
        size_t element_index;
        size_t descriptor_length;

        if (offset + 4U > declared_length)
            return SES_PARSER_ERR_MALFORMED;

        descriptor_length = (size_t)ses_be16(page + offset + 2U);
        offset += 4U;
        if (descriptor_length > declared_length - offset)
            return SES_PARSER_ERR_MALFORMED;
        offset += descriptor_length;

        for (element_index = 0U;
             element_index < (size_t)headers[header_index].count;
             element_index++) {
            if (offset + 4U > declared_length)
                return SES_PARSER_ERR_MALFORMED;

            descriptor_length = (size_t)ses_be16(page + offset + 2U);
            offset += 4U;
            if (descriptor_length > declared_length - offset)
                return SES_PARSER_ERR_MALFORMED;

            if (headers[header_index].type == SES_ELEMENT_TYPE_TEMPERATURE) {
                struct ses_parser_temperature_element *element;

                if (temperature_index >= result->temperature_element_count)
                    return SES_PARSER_ERR_MALFORMED;

                element = &result->temperature_elements[temperature_index];
                ses_copy_trimmed_text(element->descriptor,
                                      sizeof(element->descriptor),
                                      page + offset, descriptor_length,
                                      &element->descriptor_truncated);
                element->has_descriptor = element->descriptor[0] != '\0';
                if (element->has_descriptor &&
                    !ses_set_name_from_descriptor(
                        element->name, sizeof(element->name),
                        element->descriptor))
                    ses_set_default_temperature_name(element);
                temperature_index++;
            } else if (headers[header_index].type ==
                       SES_ELEMENT_TYPE_SAS_EXPANDER) {
                struct ses_parser_expander_element *element;

                if (expander_index >= result->expander_element_count)
                    return SES_PARSER_ERR_MALFORMED;
                element = &result->expander_elements[expander_index];
                ses_copy_trimmed_text(element->descriptor,
                                      sizeof(element->descriptor),
                                      page + offset, descriptor_length,
                                      &element->descriptor_truncated);
                element->has_descriptor = element->descriptor[0] != '\0';
                if (element->has_descriptor)
                    ses_copy_c_string(element->name, sizeof(element->name),
                                      element->descriptor);
                expander_index++;
            } else if (ses_is_component_type(headers[header_index].type)) {
                for (size_t component_index = 0;
                     component_index < result->component_element_count;
                     component_index++) {
                    struct ses_parser_component_element *element =
                        &result->component_elements[component_index];

                    if (element->header_index != header_index ||
                        element->element_index != element_index)
                        continue;
                    ses_copy_trimmed_text(
                        element->descriptor, sizeof(element->descriptor),
                        page + offset, descriptor_length,
                        &element->descriptor_truncated);
                    element->has_descriptor =
                        element->descriptor[0] != '\0';
                    if (element->has_descriptor &&
                        strncmp(element->descriptor, "NM=", 3U) == 0)
                        (void)ses_set_name_from_descriptor(
                            element->name, sizeof(element->name),
                            element->descriptor);
                    break;
                }
            }

            offset += descriptor_length;
        }
    }

    if (offset != declared_length)
        return SES_PARSER_ERR_MALFORMED;
    if (temperature_index != result->temperature_element_count)
        return SES_PARSER_ERR_MALFORMED;
    if (expander_index != result->expander_element_count)
        return SES_PARSER_ERR_MALFORMED;

    return SES_PARSER_OK;
}

static enum ses_parser_error ses_parse_additional_status(
    const uint8_t *page, size_t page_length, uint32_t *generation_code,
    struct ses_parser_result *result)
{
    enum ses_parser_error error;
    size_t declared_length;
    size_t offset = 8U;

    error = ses_validate_page(page, page_length, 0x0aU, &declared_length,
                              generation_code);
    if (error != SES_PARSER_OK)
        return error;

    while (offset < declared_length) {
        size_t descriptor_length;
        bool has_element_index;
        uint8_t protocol;

        if (offset + 2U > declared_length)
            return SES_PARSER_ERR_MALFORMED;
        descriptor_length = (size_t)page[offset + 1U] + 2U;
        if (descriptor_length < 2U ||
            descriptor_length > declared_length - offset)
            return SES_PARSER_ERR_MALFORMED;
        has_element_index = (page[offset] & 0x10U) != 0U;
        protocol = (uint8_t)(page[offset] & 0x0fU);
        if (has_element_index && protocol == 0x06U &&
            descriptor_length >= 16U) {
            size_t element_index = page[offset + 3U];

            for (size_t index = 0;
                 index < result->expander_element_count; index++) {
                struct ses_parser_expander_element *element =
                    &result->expander_elements[index];

                if (element->global_element_index != element_index)
                    continue;
                element->additional_status_valid = true;
                element->phy_count = page[offset + 4U];
                element->sas_address = ses_be64(page + offset + 8U);
                break;
            }
        }
        offset += descriptor_length;
    }
    return offset == declared_length ? SES_PARSER_OK :
                                       SES_PARSER_ERR_MALFORMED;
}

static enum ses_parser_error ses_parse_thresholds(
    const uint8_t *page, size_t page_length,
    const struct ses_type_header *headers, size_t header_count,
    uint32_t *generation_code, struct ses_parser_result *result)
{
    enum ses_parser_error error;
    size_t declared_length;
    size_t offset = 8U;

    error = ses_validate_page(page, page_length, 0x05U, &declared_length,
                              generation_code);
    if (error != SES_PARSER_OK)
        return error;
    for (size_t header_index = 0; header_index < header_count;
         header_index++) {
        if (offset + 4U > declared_length)
            return SES_PARSER_ERR_MALFORMED;
        offset += 4U;
        for (size_t element_index = 0;
             element_index < headers[header_index].count;
             element_index++) {
            const uint8_t *entry;

            if (offset + 4U > declared_length)
                return SES_PARSER_ERR_MALFORMED;
            entry = page + offset;
            if (headers[header_index].type ==
                SES_ELEMENT_TYPE_TEMPERATURE) {
                for (size_t index = 0;
                     index < result->temperature_element_count; index++) {
                    struct ses_parser_temperature_element *element =
                        &result->temperature_elements[index];

                    if (element->header_index != header_index ||
                        element->element_index != element_index)
                        continue;
                    element->high_critical_valid = entry[0] != 0U;
                    element->high_warning_valid = entry[1] != 0U;
                    element->low_warning_valid = entry[2] != 0U;
                    element->low_critical_valid = entry[3] != 0U;
                    element->thresholds_valid =
                        element->high_critical_valid ||
                        element->high_warning_valid ||
                        element->low_warning_valid ||
                        element->low_critical_valid;
                    if (element->high_critical_valid)
                        element->high_critical_celsius =
                            (int)entry[0] - 20;
                    if (element->high_warning_valid)
                        element->high_warning_celsius =
                            (int)entry[1] - 20;
                    if (element->low_warning_valid)
                        element->low_warning_celsius =
                            (int)entry[2] - 20;
                    if (element->low_critical_valid)
                        element->low_critical_celsius =
                            (int)entry[3] - 20;
                    break;
                }
            }
            offset += 4U;
        }
    }
    return offset == declared_length ? SES_PARSER_OK :
                                       SES_PARSER_ERR_MALFORMED;
}

enum ses_parser_error ses_parser_parse(
    struct ses_parser_result *result,
    const uint8_t *configuration_page, size_t configuration_length,
    const uint8_t *status_page, size_t status_length,
    const uint8_t *descriptor_page, size_t descriptor_length,
    const uint8_t *additional_status_page,
    size_t additional_status_length,
    const uint8_t *threshold_page, size_t threshold_length)
{
    struct ses_type_header headers[SES_PARSER_MAX_TYPE_HEADERS];
    size_t header_count;
    enum ses_parser_error error;

    if (result == NULL || configuration_page == NULL || status_page == NULL ||
        configuration_length == 0U || status_length == 0U)
        return SES_PARSER_ERR_ARGUMENT;
    if ((descriptor_page == NULL) != (descriptor_length == 0U))
        return SES_PARSER_ERR_ARGUMENT;
    if ((additional_status_page == NULL) !=
        (additional_status_length == 0U))
        return SES_PARSER_ERR_ARGUMENT;
    if ((threshold_page == NULL) != (threshold_length == 0U))
        return SES_PARSER_ERR_ARGUMENT;

    memset(result, 0, sizeof(*result));
    result->aggregates.temperature_max = INT_MIN;
    ses_copy_status_name(result->temperatures.overall_status_name,
                         sizeof(result->temperatures.overall_status_name),
                         SES_ELEMENT_STATUS_UNSUPPORTED);

    error = ses_parse_configuration(configuration_page, configuration_length,
                                    headers, &header_count,
                                    &result->configuration_generation_code,
                                    &result->enclosure_logical_identifier);
    if (error != SES_PARSER_OK)
        return error;

    error = ses_parse_status(status_page, status_length, headers, header_count,
                             &result->status_generation_code, result);
    if (error != SES_PARSER_OK)
        return error;
    if (result->aggregates.temperature_max == INT_MIN)
        result->aggregates.temperature_max = 0;

    if (descriptor_page != NULL) {
        error = ses_parse_descriptors(
            descriptor_page, descriptor_length, headers, header_count,
            &result->descriptor_generation_code, result);
        if (error != SES_PARSER_OK)
            return error;
        result->has_descriptor_page = true;
    }
    if (additional_status_page != NULL) {
        error = ses_parse_additional_status(
            additional_status_page, additional_status_length,
            &result->additional_status_generation_code, result);
        if (error != SES_PARSER_OK)
            return error;
        result->has_additional_status_page = true;
    }
    if (threshold_page != NULL) {
        error = ses_parse_thresholds(
            threshold_page, threshold_length, headers, header_count,
            &result->threshold_generation_code, result);
        if (error != SES_PARSER_OK)
            return error;
        result->has_threshold_page = true;
    }

    return SES_PARSER_OK;
}

size_t ses_parser_merge_sas_connectors(
    struct ses_parser_result *destination,
    const struct ses_parser_result *source)
{
    size_t merged = 0U;

    if (destination == NULL || source == NULL)
        return 0U;

    for (size_t source_index = 0U;
         source_index < source->component_element_count; source_index++) {
        const struct ses_parser_component_element *source_element =
            &source->component_elements[source_index];

        if (source_element->element_type != SES_COMPONENT_SAS_CONNECTOR ||
            !source_element->installed)
            continue;

        for (size_t destination_index = 0U;
             destination_index < destination->component_element_count;
             destination_index++) {
            struct ses_parser_component_element *destination_element =
                &destination->component_elements[destination_index];

            if (destination_element->element_type !=
                    SES_COMPONENT_SAS_CONNECTOR ||
                destination_element->element_index !=
                    source_element->element_index ||
                destination_element->installed)
                continue;

            if (!destination_element->is_fault &&
                source_element->is_fault)
                destination->aggregates.fault_count++;
            *destination_element = *source_element;
            destination_element->ordinal = destination_index;
            merged++;
            break;
        }
    }

    return merged;
}

const char *ses_parser_error_string(enum ses_parser_error error)
{
    switch (error) {
    case SES_PARSER_OK:
        return "ok";
    case SES_PARSER_ERR_ARGUMENT:
        return "invalid argument";
    case SES_PARSER_ERR_PAGE_CODE:
        return "unexpected page code";
    case SES_PARSER_ERR_TRUNCATED:
        return "truncated page";
    case SES_PARSER_ERR_MALFORMED:
        return "malformed page";
    case SES_PARSER_ERR_BOUNDS:
        return "bounded array overflow";
    default:
        return "unknown parser error";
    }
}

const char *ses_status_code_name(uint8_t status_code)
{
    switch (status_code) {
    case SES_ELEMENT_STATUS_UNSUPPORTED:
        return "Unsupported";
    case SES_ELEMENT_STATUS_OK:
        return "OK";
    case SES_ELEMENT_STATUS_CRITICAL:
        return "Critical";
    case SES_ELEMENT_STATUS_NONCRITICAL:
        return "Noncritical";
    case SES_ELEMENT_STATUS_UNRECOVERABLE:
        return "Unrecoverable";
    case SES_ELEMENT_STATUS_NOT_INSTALLED:
        return "Not installed";
    case SES_ELEMENT_STATUS_UNKNOWN:
        return "Unknown";
    case SES_ELEMENT_STATUS_NOT_AVAILABLE:
        return "Not available";
    default:
        return "Reserved";
    }
}

const char *ses_component_type_name(uint8_t element_type)
{
    switch (element_type) {
    case SES_COMPONENT_POWER_SUPPLY:
        return "Power supply";
    case SES_COMPONENT_COOLING:
        return "Fan";
    case SES_COMPONENT_AUDIBLE_ALARM:
        return "Audible alarm";
    case SES_COMPONENT_CONTROLLER:
        return "Controller";
    case SES_COMPONENT_ENCLOSURE:
        return "Enclosure";
    case SES_COMPONENT_VOLTAGE:
        return "Voltage sensor";
    case SES_COMPONENT_CURRENT:
        return "Current sensor";
    case SES_COMPONENT_SAS_CONNECTOR:
        return "SAS connector";
    default:
        return "SES component";
    }
}

bool ses_status_code_is_fault(uint8_t status_code)
{
    return status_code == SES_ELEMENT_STATUS_NONCRITICAL ||
           status_code == SES_ELEMENT_STATUS_CRITICAL ||
           status_code == SES_ELEMENT_STATUS_UNRECOVERABLE;
}
