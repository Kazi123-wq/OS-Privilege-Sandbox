/* A normal, well-behaved program that does a small amount of work and
 * exits cleanly. Used as the "nothing suspicious happened" control case. */
#include <stdio.h>
int main(void) {
    printf("well_behaved: doing some harmless work...\n");
    long sum = 0;
    for (long i = 0; i < 100000000L; i++) sum += i;
    printf("well_behaved: done, sum=%ld\n", sum);
    return 0;
}
