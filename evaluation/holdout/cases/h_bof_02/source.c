#include <stdio.h>
#include <string.h>

void join_words(const char *a, const char *b) {
    char out[16];
    strcpy(out, a);
    strcat(out, " ");
    strcat(out, b);
    puts(out);
}
