#ifndef ALERT_LOGIC_H
#define ALERT_LOGIC_H

#include <stdint.h>
#include <time.h>

enum em_alert_transition {
    EM_ALERT_NONE,
    EM_ALERT_PROBLEM,
    EM_ALERT_SEVERITY_CHANGED,
    EM_ALERT_CONDITION_CHANGED,
    EM_ALERT_REMINDER
};

enum em_alert_transition em_classify_alert_transition(
    int previous_exists, int previous_severity, uint64_t previous_fingerprint,
    time_t previous_sent, int current_severity, uint64_t current_fingerprint,
    time_t now, long reminder_interval);

const char *em_alert_transition_name(enum em_alert_transition transition);

#endif
