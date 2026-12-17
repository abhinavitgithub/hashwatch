#include <stdio.h>
#include "hashwatch.h"

int main(int argc, char **argv) {
    const char *target = (argc > 1) ? argv[1] : ".";
    char *json = hashwatch_scan_json(target);
    if (json == NULL) {
        fprintf(stderr, "Failed to scan path: %s\n", target);
        return 1;
    }

    printf("%s\n", json);
    hashwatch_free_string(json);
    return 0;
}
