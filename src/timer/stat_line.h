#ifndef TIMER_STAT_LINE_H
#define TIMER_STAT_LINE_H

#include <stddef.h>
#include <string.h>

/* Parse one /proc/<pid>/stat line: the comm is between the first '(' and the
 * last ')' (a comm may contain spaces and ')'; the numeric fields after it
 * contain no ')'), the state letter follows ") ".  Returns 1 on success and 0
 * on a malformed line (with *state left 0).  The state and comm come from the
 * same buffer, i.e. the same read of the task (timer-core-state-d-hardening
 * plan §5: the phase witness must not be a second, later read). */
static inline int timer_stat_parse(const char *buf, char *state, char *comm,
                                   size_t comm_n)
{
    const char *l, *r;
    size_t len;

    if (state)
        *state = 0;
    if (comm && comm_n)
        comm[0] = 0;
    if (!buf || !state)
        return 0;
    l = strchr(buf, '(');
    r = strrchr(buf, ')');
    if (!l || !r || r <= l || r[1] != ' ' || !r[2])
        return 0;
    *state = r[2];
    if (comm && comm_n)
    {
        len = (size_t)(r - l - 1);
        if (len >= comm_n)
            len = comm_n - 1;
        memcpy(comm, l + 1, len);
        comm[len] = 0;
    }
    return 1;
}

#endif /* TIMER_STAT_LINE_H */
