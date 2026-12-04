#include <stdio.h>
#include <string.h>

void copy_code(const char *src, size_t n) {
    char code[8];
    if (n > sizeof(code) - 1)
        n = sizeof(code) - 1;
    strncpy(code, src, n);
    code[n] = '\0';
    puts(code);
}
