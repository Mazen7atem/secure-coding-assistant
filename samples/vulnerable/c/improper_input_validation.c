#include <stdlib.h>
void update(char **argv) {
    int i = atoi(argv[1]);
    int values[10]; values[i] = 1; // VULNERABLE
}
