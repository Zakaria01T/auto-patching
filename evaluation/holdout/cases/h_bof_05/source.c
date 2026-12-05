#include <stdio.h>
#include <string.h>

void copy_code(const char *src, size_t n) {
    char code[8];
    strncpy(code, src, n);
    code[7] = '\0';
    puts(code);
}
