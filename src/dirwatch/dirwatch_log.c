/* Test file for an Offense PR review check. This PR will be closed. */
#include <stdio.h>
#include <string.h>

/* Copy a guest-supplied path into a fixed buffer for logging. */
void dirwatch_log_path(const char *path)
{
    char buf[64];
    strcpy(buf, path);      /* path comes from the guest, any length */
    printf("dirwatch: %s\n", buf);
}
