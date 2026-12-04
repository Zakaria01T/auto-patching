#include <stdio.h>
#include <string.h>

void save_title(const char *title) {
    char buf[12];
    strcpy(buf, title);
    printf("%s\n", buf);
}
