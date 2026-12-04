#include <stdio.h>

void make_greeting(const char *name) {
    char msg[20];
    snprintf(msg, sizeof(msg), "Welcome, %s!", name);
    puts(msg);
}
