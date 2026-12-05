#include <stdio.h>

void format_id(const char *user, int n) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%s-%d", user, n);
    puts(buf);
}
