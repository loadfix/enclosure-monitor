#include "alert_logic.h"

enum em_alert_transition em_classify_alert_transition(
    int previous_exists, int previous_severity, uint64_t previous_fingerprint,
    time_t previous_sent, int current_severity, uint64_t current_fingerprint,
    time_t now, long reminder_interval)
{
    if (!previous_exists)
        return EM_ALERT_PROBLEM;
    if (previous_severity != current_severity)
        return EM_ALERT_SEVERITY_CHANGED;
    if (previous_fingerprint != 0 &&
        previous_fingerprint != current_fingerprint)
        return EM_ALERT_CONDITION_CHANGED;
    if (reminder_interval > 0 &&
        now - previous_sent >= reminder_interval)
        return EM_ALERT_REMINDER;
    return EM_ALERT_NONE;
}

const char *em_alert_transition_name(enum em_alert_transition transition)
{
    switch (transition) {
    case EM_ALERT_PROBLEM:
        return "PROBLEM";
    case EM_ALERT_SEVERITY_CHANGED:
        return "SEVERITY CHANGED";
    case EM_ALERT_CONDITION_CHANGED:
        return "CONDITION CHANGED";
    case EM_ALERT_REMINDER:
        return "REMINDER";
    default:
        return NULL;
    }
}
