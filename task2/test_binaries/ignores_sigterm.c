/* Simulates evasive malware that installs a handler to ignore SIGTERM,
 * so that SIGKILL (which cannot be caught, blocked, or ignored) is the
 * only mechanism guaranteed to stop it. Used to test the SIGKILL
 * fallback in the sandbox's termination policy. */
#include <signal.h>
#include <unistd.h>
void ignore(int sig) { (void)sig; }
int main(void) {
    signal(SIGTERM, ignore);
    for (;;) { pause(); }
    return 0;
}
