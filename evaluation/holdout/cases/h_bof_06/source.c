#include <stdio.h>

void make_greeting(const char *name) {
    char msg[20];
    sprintf(msg, "Welcome, %s!", name);
    puts(msg);
}
