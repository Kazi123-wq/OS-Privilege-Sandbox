/*
 * frontend.c
 * -----------------------------------------------------------------------
 * Untrusted, unprivileged half of the privilege-separated authentication
 * service.
 *
 * Responsibilities (and ONLY these - it never sees the shadow database and
 * never runs with elevated privilege):
 *   1. Read a username/password from the terminal.
 *   2. Place the password in a POSIX shared-memory segment (never on a
 *      pipe, never in argv, never in an environment variable - all of
 *      those are visible to other processes on the system via /proc).
 *   3. fork()+execve() the backend as a completely separate executable
 *      image (process isolation - not a thread, not a function call).
 *   4. Talk to the backend over a UNIX domain socket (socketpair) to
 *      exchange the request/response and to let the backend authenticate
 *      the frontend's identity via SO_PEERCRED.
 *   5. Zero and unlink the shared memory once the exchange is complete.
 * -----------------------------------------------------------------------
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <termios.h>
#include <errno.h>
#include "common.h"

extern char **environ;

/* Turn terminal echo off/on so the password is not shown on screen. */
static void set_echo(int on) {
    struct termios t;
    if (tcgetattr(STDIN_FILENO, &t) != 0) return;
    if (on) t.c_lflag |= ECHO;
    else    t.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &t);
}

int main(void) {
    char username[MAX_USER_LEN];
    char password[PASS_BUF_SIZE];
    char shm_name[SHM_NAME_LEN];

    printf("=== Privilege-Separated Login (frontend, pid=%d, uid=%d) ===\n",
           getpid(), getuid());

    printf("Username: ");
    fflush(stdout);
    if (!fgets(username, sizeof(username), stdin)) return 1;
    username[strcspn(username, "\n")] = '\0';

    printf("Password: ");
    fflush(stdout);
    set_echo(0);
    if (!fgets(password, sizeof(password), stdin)) { set_echo(1); return 1; }
    set_echo(1);
    printf("\n");
    password[strcspn(password, "\n")] = '\0';

    /* ---- 1. Create the shared-memory segment for the password ---- */
    snprintf(shm_name, sizeof(shm_name), "/authshm_%d", getpid());
    int shm_fd = shm_open(shm_name, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (shm_fd < 0) { perror("shm_open"); return 1; }
    if (ftruncate(shm_fd, PASS_BUF_SIZE) != 0) { perror("ftruncate"); return 1; }

    char *shm_ptr = mmap(NULL, PASS_BUF_SIZE, PROT_READ | PROT_WRITE,
                          MAP_SHARED, shm_fd, 0);
    if (shm_ptr == MAP_FAILED) { perror("mmap"); return 1; }

    /* Try to prevent this page from ever being written to swap. Failure
     * is non-fatal in a container without CAP_IPC_LOCK, but we still try. */
    if (mlock(shm_ptr, PASS_BUF_SIZE) != 0)
        fprintf(stderr, "[frontend] warning: mlock failed (%s) - continuing\n",
                strerror(errno));

    memset(shm_ptr, 0, PASS_BUF_SIZE);
    strncpy(shm_ptr, password, PASS_BUF_SIZE - 1);

    /* Wipe the stack copy of the password immediately. explicit_bzero()
     * (unlike memset()) is guaranteed by the C library never to be
     * optimised away by the compiler, which is important because this
     * buffer holds a secret that must not survive in memory or in a
     * core dump. See README "Disassembly" note. */
    explicit_bzero(password, sizeof(password));

    /* ---- 2. Create the IPC channel BEFORE forking ---- */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { perror("socketpair"); return 1; }

    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 1; }

    if (pid == 0) {
        /* ---- Child: becomes the backend via execve() ----
         * This is real process isolation: a brand new address space and
         * a brand new executable image, not a thread sharing our memory. */
        close(sv[0]);
        char fdstr[16];
        snprintf(fdstr, sizeof(fdstr), "%d", sv[1]);
        char *argv[] = { "./backend", fdstr, shm_name, NULL };
        execve("./backend", argv, environ);
        perror("execve backend");   /* only reached if execve fails */
        _exit(127);
    }

    /* ---- Parent (frontend) continues ---- */
    close(sv[1]);

    auth_request_t req;
    memset(&req, 0, sizeof(req));
    req.magic = PROTO_MAGIC;
    strncpy(req.shm_name, shm_name, SHM_NAME_LEN - 1);
    strncpy(req.username, username, MAX_USER_LEN - 1);

    if (write(sv[0], &req, sizeof(req)) != (ssize_t)sizeof(req)) {
        perror("write request");
    }

    auth_response_t resp;
    ssize_t n = read(sv[0], &resp, sizeof(resp));

    int authenticated = 0;
    if (n == (ssize_t)sizeof(resp) && resp.magic == PROTO_MAGIC) {
        authenticated = (resp.result == 1);
    } else {
        fprintf(stderr, "[frontend] malformed or missing response from backend\n");
    }

    printf("Result: %s\n", authenticated ? "ACCESS GRANTED" : "ACCESS DENIED");

    /* ---- 3. Clean up the secret before it can leak anywhere ---- */
    explicit_bzero(shm_ptr, PASS_BUF_SIZE);
    munlock(shm_ptr, PASS_BUF_SIZE);
    munmap(shm_ptr, PASS_BUF_SIZE);
    close(shm_fd);
    shm_unlink(shm_name);
    close(sv[0]);

    int status;
    waitpid(pid, &status, 0);

    return authenticated ? 0 : 1;
}
