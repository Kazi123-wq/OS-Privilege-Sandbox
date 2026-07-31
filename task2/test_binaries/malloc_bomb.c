/* Simulates a memory-exhaustion attack - keeps allocating and touching
 * pages so RSS actually grows (malloc() alone wouldn't grow RSS).
 * Used to test the sandbox's memory-limit enforcement. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    for (;;) {
        char *p = malloc(1024 * 1024); /* 1 MB */
        if (!p) break;
        memset(p, 1, 1024 * 1024);     /* force pages to be resident */
        usleep(10000);
    }
    return 0;
}
