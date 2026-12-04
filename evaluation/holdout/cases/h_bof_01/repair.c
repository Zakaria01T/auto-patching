#include <stdio.h>
#include <string.h>

void save_title(const char *title) {
    char buf[12];
    snprintf(buf, sizeof(buf), "%s", title);
    printf("%s\n", buf);
}
