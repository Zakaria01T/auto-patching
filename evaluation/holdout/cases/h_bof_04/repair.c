#include <stdio.h>

void read_name(void) {
    char name[16];
    if (scanf("%15s", name) == 1)
        printf("Hi %s\n", name);
}
