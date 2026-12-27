#include <string.h>
void copy(char *input) {
    char buffer[32]; strcpy(buffer, input); // VULNERABLE
}
