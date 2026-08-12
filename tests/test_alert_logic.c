#include "../alert_logic.h"

#include <assert.h>

int main(void)
{
    time_t now = 10000;

    assert(em_classify_alert_transition(
               0, 0, 0, 0, 2, 100, now, 3600) == EM_ALERT_PROBLEM);
    assert(em_classify_alert_transition(
               1, 2, 100, 9000, 3, 100, now, 3600) ==
           EM_ALERT_SEVERITY_CHANGED);
    assert(em_classify_alert_transition(
               1, 2, 100, 9000, 2, 101, now, 3600) ==
           EM_ALERT_CONDITION_CHANGED);
    assert(em_classify_alert_transition(
               1, 2, 0, 9000, 2, 101, now, 3600) == EM_ALERT_NONE);
    assert(em_classify_alert_transition(
               1, 2, 100, 5000, 2, 100, now, 3600) ==
           EM_ALERT_REMINDER);
    assert(em_classify_alert_transition(
               1, 2, 100, 9000, 2, 100, now, 3600) == EM_ALERT_NONE);
    assert(em_alert_transition_name(EM_ALERT_CONDITION_CHANGED) != NULL);
    assert(em_alert_transition_name(EM_ALERT_NONE) == NULL);
    return 0;
}
