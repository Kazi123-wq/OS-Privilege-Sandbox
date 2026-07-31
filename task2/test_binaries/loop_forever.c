/* Simulates a hung / runaway malicious process - never exits on its own.
 * Used to test the sandbox's wall-clock time-limit enforcement. */
int main(void) {
    volatile long i = 0;
    for (;;) { i++; }
    return 0;
}
