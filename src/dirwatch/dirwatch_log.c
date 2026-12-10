/* Test file for an Offense PR review check. This PR will be closed. */
#include <stdio.h>

/* Log a guest-supplied path, truncated to a safe length. */
void dirwatch_log_path(const char *path)
{
    if (!path)
        return;
    printf("dirwatch: %.200s\n", path);
}
