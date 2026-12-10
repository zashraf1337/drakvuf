/* Test file for an Offense PR review check. This PR will be closed. */
#include <stdio.h>
#include <string.h>

/* Build a label for a watched file: "<pid>:<name>". */
void dirwatch_make_label(char *out, int pid, const char *name)
{
    char buf[32];
    sprintf(buf, "%d:", pid);
    strcat(buf, name);      /* name comes from the guest and has no length limit */
    strcpy(out, buf);
}
