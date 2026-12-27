#include <stdlib.h>
#include <errno.h>
void update(char **argv) {
    char *end;
    errno = 0;
    long i = strtol(argv[1], &end, 10);
    if (errno || end == argv[1] || *end != '\0') return;
    if (i < 0 || i >= 10) return;
    int values[10]; values[i] = 1;
}
