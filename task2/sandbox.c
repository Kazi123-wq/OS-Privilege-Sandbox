/*
 * sandbox.c
 * -----------------------------------------------------------------------
 * User-space sandbox controller for running untrusted binaries under
 * external supervision.
 *
 * Design:
 *   - The parent process fork()s a child and the child execve()'s the
 *     untrusted binary. The untrusted binary never knows it is being
 *     watched and never participates in its own monitoring or
 *     termination - all control is external, from the parent.
 *   - The parent runs TWO pthreads in addition to its main thread:
 *       watchdog_thread   - enforces a hard wall-clock time limit
 *       resource_thread   - polls /proc/<pid>/status for RSS memory and
 *                           kills the child if it exceeds a limit
 *   - Shared state (child pid, whether it has exited, resource totals)
 *     is protected with a mutex and the "has the child exited" flag is
 *     additionally an atomic so a thread can check it without blocking
 *     on the mutex in the fast path.
 *   - Termination policy: SIGTERM first (grace period), then SIGKILL if
 *     the child is still alive - both enforced purely by the parent via
 *     signals, never anything the child could intercept and ignore for
 *     SIGKILL.
 * -----------------------------------------------------------------------
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <time.h>
#include <errno.h>
#include <stdarg.h>

#define DEFAULT_TIME_LIMIT_SEC   5
#define DEFAULT_MEM_LIMIT_KB     (64 * 1024)   /* 64 MB */
#define POLL_INTERVAL_US         (100 * 1000)  /* 100 ms */
#define GRACE_PERIOD_US          (500 * 1000)  /* 500 ms between TERM and KILL */

typedef struct {
    pid_t   child_pid;
    long    time_limit_sec;
    long    mem_limit_kb;
    long    peak_rss_kb;
    atomic_int child_exited;   /* set by the reaper once waitpid() returns */
    atomic_int kill_reason_set;
    char    kill_reason[128];
    pthread_mutex_t lock;
    FILE   *log;
} sandbox_state_t;

static sandbox_state_t g_state;

static void slog(const char *fmt, ...) {
    va_list ap;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    pthread_mutex_lock(&g_state.lock);
    if (g_state.log) {
        fprintf(g_state.log, "[t=%5ld.%03ld] ", ts.tv_sec, ts.tv_nsec / 1000000);
        va_start(ap, fmt);
        vfprintf(g_state.log, fmt, ap);
        va_end(ap);
        fflush(g_state.log);
    }
    pthread_mutex_unlock(&g_state.lock);
}

/* Read VmRSS (KB) for a given pid straight from the kernel's /proc
 * interface - an external, kernel-verified measurement that the
 * monitored process cannot influence or lie about. */
static long read_rss_kb(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    long rss = -1;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            sscanf(line + 6, "%ld", &rss);
            break;
        }
    }
    fclose(f);
    return rss;
}

/* Enforce the termination policy: SIGTERM, wait a grace period, SIGKILL
 * if still alive. This runs from whichever monitoring thread detected
 * the violation. */
static void enforce_termination(const char *reason) {
    pthread_mutex_lock(&g_state.lock);
    if (!atomic_load(&g_state.kill_reason_set)) {
        strncpy(g_state.kill_reason, reason, sizeof(g_state.kill_reason) - 1);
        atomic_store(&g_state.kill_reason_set, 1);
    }
    pid_t pid = g_state.child_pid;
    pthread_mutex_unlock(&g_state.lock);

    if (pid <= 0 || atomic_load(&g_state.child_exited)) return;

    slog("ENFORCE: %s -> sending SIGTERM to pid %d\n", reason, pid);
    kill(pid, SIGTERM);
    usleep(GRACE_PERIOD_US);

    if (!atomic_load(&g_state.child_exited)) {
        slog("ENFORCE: child still alive after grace period -> SIGKILL pid %d\n", pid);
        kill(pid, SIGKILL);
    }
}

/* Thread 1: hard wall-clock time limit, independent of anything the
 * monitored process does - it cannot request more time or "cooperate"
 * its way out of this deadline. */
static void *watchdog_thread(void *arg) {
    (void)arg;
    long limit = g_state.time_limit_sec;
    slog("watchdog: armed for %ld s\n", limit);
    long waited_us = 0;
    while (waited_us < limit * 1000000L) {
        if (atomic_load(&g_state.child_exited)) return NULL;
        usleep(POLL_INTERVAL_US);
        waited_us += POLL_INTERVAL_US;
    }
    if (!atomic_load(&g_state.child_exited)) {
        char reason[64];
        snprintf(reason, sizeof(reason), "time limit of %ld s exceeded", limit);
        enforce_termination(reason);
    }
    return NULL;
}

/* Thread 2: resource monitor - polls RSS memory externally via /proc. */
static void *resource_thread(void *arg) {
    (void)arg;
    slog("resource monitor: armed for %ld KB RSS limit\n", g_state.mem_limit_kb);
    while (!atomic_load(&g_state.child_exited)) {
        long rss = read_rss_kb(g_state.child_pid);
        if (rss >= 0) {
            pthread_mutex_lock(&g_state.lock);
            if (rss > g_state.peak_rss_kb) g_state.peak_rss_kb = rss;
            pthread_mutex_unlock(&g_state.lock);

            if (rss > g_state.mem_limit_kb) {
                char reason[64];
                snprintf(reason, sizeof(reason),
                         "memory limit exceeded (%ld KB > %ld KB)", rss, g_state.mem_limit_kb);
                enforce_termination(reason);
                return NULL;
            }
        }
        usleep(POLL_INTERVAL_US);
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <untrusted_binary> [args...] "
                        "[--time-limit S] [--mem-limit KB]\n", argv[0]);
        return 1;
    }

    memset(&g_state, 0, sizeof(g_state));
    g_state.time_limit_sec = DEFAULT_TIME_LIMIT_SEC;
    g_state.mem_limit_kb   = DEFAULT_MEM_LIMIT_KB;
    pthread_mutex_init(&g_state.lock, NULL);
    g_state.log = fopen("sandbox.log", "a");

    /* Simple trailing-flag parsing for --time-limit / --mem-limit so the
     * target binary's own argv (argv[1..]) is passed through untouched. */
    int target_argc = argc;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--time-limit") == 0 && i + 1 < argc) {
            g_state.time_limit_sec = atol(argv[i + 1]);
            if (target_argc > i) target_argc = i;
        } else if (strcmp(argv[i], "--mem-limit") == 0 && i + 1 < argc) {
            g_state.mem_limit_kb = atol(argv[i + 1]);
            if (target_argc > i) target_argc = i;
        }
    }

    slog("=== sandbox controller starting, target=%s, time_limit=%lds, mem_limit=%ldKB ===\n",
         argv[1], g_state.time_limit_sec, g_state.mem_limit_kb);

    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }

    if (pid == 0) {
        /* ---- Child: the untrusted binary. It is execve()'d, meaning
         * this process's memory image is entirely replaced - it shares
         * nothing with the supervisor beyond the pid and open fds we
         * choose to leave it, and it has no code path back into the
         * supervisor's monitoring logic. ---- */
        char **target_argv = &argv[1];
        char *saved = NULL;
        if (target_argc < argc) { saved = argv[target_argc]; argv[target_argc] = NULL; }
        execv(argv[1], target_argv);
        perror("execv target");   /* only reached on failure */
        if (saved) argv[target_argc] = saved;
        _exit(127);
    }

    /* ---- Parent (supervisor) ---- */
    g_state.child_pid = pid;
    slog("supervisor: child pid=%d started\n", pid);

    pthread_t wt, rt;
    pthread_create(&wt, NULL, watchdog_thread, NULL);
    pthread_create(&rt, NULL, resource_thread, NULL);

    int status = 0;
    pid_t reaped = waitpid(pid, &status, 0);
    atomic_store(&g_state.child_exited, 1);

    pthread_join(wt, NULL);
    pthread_join(rt, NULL);

    if (reaped == pid) {
        if (WIFEXITED(status)) {
            slog("RESULT: child exited normally, status=%d\n", WEXITSTATUS(status));
            printf("Child exited normally with status %d\n", WEXITSTATUS(status));
        } else if (WIFSIGNALED(status)) {
            int sig = WTERMSIG(status);
            slog("RESULT: child terminated by signal %d (%s)%s%s\n",
                 sig, strsignal(sig),
                 atomic_load(&g_state.kill_reason_set) ? " reason: " : "",
                 atomic_load(&g_state.kill_reason_set) ? g_state.kill_reason : "");
            printf("Child terminated by signal %d (%s)\n", sig, strsignal(sig));
            if (atomic_load(&g_state.kill_reason_set))
                printf("Enforcement reason: %s\n", g_state.kill_reason);
        }
    }
    slog("supervisor: peak RSS observed = %ld KB\n", g_state.peak_rss_kb);
    printf("Peak RSS observed: %ld KB\n", g_state.peak_rss_kb);

    if (g_state.log) fclose(g_state.log);
    pthread_mutex_destroy(&g_state.lock);
    return 0;
}
