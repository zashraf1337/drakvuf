/* Test file for an Offense PR review check. This PR will be closed. */
#include <stdio.h>
#include <string.h>

/* Build a label for a watched file: "<pid>:<name>".
 * Returns the length written, or -1 if the label did not fit. */
int dirwatch_make_label(char *out, size_t out_len, int pid, const char *name)
{
    if (!out || out_len == 0 || !name)
        return -1;
    int n = snprintf(out, out_len, "%d:%s", pid, name);
    if (n < 0 || (size_t)n >= out_len)
        return -1;
    return n;
}
