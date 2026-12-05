#include <stdio.h>
#include <string.h>

void join_words(const char *a, const char *b) {
    char out[16];
    snprintf(out, sizeof(out), "%s %s", a, b);
    puts(out);
}
