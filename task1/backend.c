/*
 * backend.c
 * -----------------------------------------------------------------------
 * Privileged half of the privilege-separated authentication service.
 *
 * Intended deployment: this binary is installed setuid-root
 *   (chown root:root backend && chmod 4755 backend)
 * so that when the frontend execve()'s it, the OS grants it euid=0 for
 * exactly as long as it needs root (to read the shadow database), after
 * which it PERMANENTLY drops privileges with setresuid() before doing
 * anything else - including before it validates a single byte from the
 * network/socket. This is the operating-system-level implementation of
 * least privilege: the window during which this process holds root is
 * as small as possible and the drop cannot be undone.
 *
 * If the binary is NOT installed setuid-root (e.g. while testing) it
 * simply runs as the invoking user throughout; the setresuid() call
 * still executes and is still verified, it just has no-op effect because
 * real/effective/saved uid are already identical.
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
#include <sys/types.h>
#include <sys/stat.h>
#include <crypt.h>
#include <errno.h>
#include <stdarg.h>
#include "common.h"

#define SHADOW_DB "shadow.db"
#define LOG_FILE  "backend.log"

static FILE *logf = NULL;

static void logmsg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (logf) { vfprintf(logf, fmt, ap); fflush(logf); }
    va_end(ap);
}

/* ---- Runtime check #1: read /proc/self/status and print the four uid
 * fields (real, effective, saved, filesystem). This is an independent,
 * OS-level confirmation of the privilege state that does not rely on
 * trusting the C library's view of things. */
static void log_proc_uids(const char *label) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Uid:", 4) == 0) {
            logmsg("[backend] %s /proc/self/status -> %s", label, line);
            break;
        }
    }
    fclose(f);
}

/* ---- Runtime check #2: getresuid() straight from the kernel. ---- */
static void log_getresuid(const char *label) {
    uid_t r, e, s;
    if (getresuid(&r, &e, &s) == 0)
        logmsg("[backend] %s getresuid() -> real=%d effective=%d saved=%d\n",
               label, (int)r, (int)e, (int)s);
}

/* Look up "username:hash" in the local shadow-style database.
 * Returns 1 and fills hash_out on match, 0 if user not found. */
static int lookup_hash(const char *username, char *hash_out, size_t outlen) {
    FILE *f = fopen(SHADOW_DB, "r");
    if (!f) { logmsg("[backend] cannot open %s: %s\n", SHADOW_DB, strerror(errno)); return 0; }
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = 0;
        char *colon = strchr(line, ':');
        if (!colon) continue;
        *colon = 0;
        if (strcmp(line, username) == 0) {
            strncpy(hash_out, colon + 1, outlen - 1);
            hash_out[outlen - 1] = 0;
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

int main(int argc, char *argv[]) {
    logf = fopen(LOG_FILE, "a");

    if (argc != 3) {
        logmsg("[backend] rejected: bad argv count (%d)\n", argc);
        return 1;
    }
    int sock_fd = atoi(argv[1]);
    const char *shm_name = argv[2];

    logmsg("\n[backend] started pid=%d, socket fd=%d, shm=%s\n",
           getpid(), sock_fd, shm_name);
    log_getresuid("startup");
    log_proc_uids("startup");

    /* ---------------------------------------------------------------
     * PRIVILEGE DROP - happens first, before any request is parsed and
     * before the shared memory is even opened. setresuid(getuid(), ...)
     * sets real, effective AND saved uid to the invoking user's real
     * uid, which removes the ability to setuid(0) back later -
     * the drop is irreversible, exactly as the assignment requires.
     * --------------------------------------------------------------- */
    uid_t real_uid = getuid();
    if (setresuid(real_uid, real_uid, real_uid) != 0) {
        logmsg("[backend] setresuid FAILED: %s\n", strerror(errno));
        /* Fail closed: refuse to continue if we could not confirm the
         * privilege drop, rather than silently running elevated. */
        return 1;
    }
    log_getresuid("after setresuid");
    log_proc_uids("after setresuid");

    if (geteuid() != real_uid || getuid() != real_uid) {
        logmsg("[backend] FATAL: privilege drop verification failed\n");
        return 1;
    }
    logmsg("[backend] privilege drop verified: euid==uid==%d\n", (int)real_uid);

    /* ---------------------------------------------------------------
     * ATTACK RESISTANCE #1: verify who is actually on the other end of
     * the socket using SO_PEERCRED (kernel-supplied, cannot be spoofed
     * by the peer). We only expect to be talking to our own parent.
     * --------------------------------------------------------------- */
    struct ucred peer;
    socklen_t len = sizeof(peer);
    if (getsockopt(sock_fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) != 0) {
        logmsg("[backend] rejected: SO_PEERCRED failed: %s\n", strerror(errno));
        return 1;
    }
    logmsg("[backend] peer credentials: pid=%d uid=%d gid=%d\n",
           peer.pid, peer.uid, peer.gid);
    if (peer.pid != getppid()) {
        logmsg("[backend] rejected: peer pid %d is not our parent %d\n",
               peer.pid, getppid());
        return 1;
    }

    /* ---------------------------------------------------------------
     * ATTACK RESISTANCE #2: read exactly one well-formed request. Any
     * short read or bad magic byte is rejected outright - no partial
     * parsing, no "best effort" recovery.
     * --------------------------------------------------------------- */
    auth_request_t req;
    ssize_t n = read(sock_fd, &req, sizeof(req));
    if (n != (ssize_t)sizeof(req) || req.magic != PROTO_MAGIC) {
        logmsg("[backend] rejected: malformed request (n=%zd)\n", n);
        auth_response_t bad = { PROTO_MAGIC, 0 };
        write(sock_fd, &bad, sizeof(bad));
        return 1;
    }
    req.username[MAX_USER_LEN - 1] = 0;
    logmsg("[backend] validation request for user '%s'\n", req.username);

    /* ---- Open the (already-created) shared memory read-only ---- */
    int shm_fd = shm_open(shm_name, O_RDONLY, 0600);
    unsigned char result = 0;
    if (shm_fd < 0) {
        logmsg("[backend] shm_open failed: %s\n", strerror(errno));
    } else {
        char *shm_ptr = mmap(NULL, PASS_BUF_SIZE, PROT_READ, MAP_SHARED, shm_fd, 0);
        if (shm_ptr == MAP_FAILED) {
            logmsg("[backend] mmap failed: %s\n", strerror(errno));
        } else {
            char stored_hash[256];
            if (lookup_hash(req.username, stored_hash, sizeof(stored_hash))) {
                struct crypt_data cdata;
                cdata.initialized = 0;
                char *computed = crypt_r(shm_ptr, stored_hash, &cdata);
                if (computed && strcmp(computed, stored_hash) == 0) {
                    result = 1;
                }
                /* wipe the crypt_data working buffer, it briefly held
                 * key-derivation state derived from the secret. */
                explicit_bzero(&cdata, sizeof(cdata));
            } else {
                logmsg("[backend] no such user in %s\n", SHADOW_DB);
            }

            /* Local, mutable copy is never made; we read the password
             * straight out of shared memory and never copy it onto our
             * own stack/heap, minimising its lifetime in this process. */
            munmap(shm_ptr, PASS_BUF_SIZE);
        }
        close(shm_fd);
    }
    /* NOTE: backend does not shm_unlink() - the frontend, which created
     * the segment, is the owner and is responsible for destroying it. */

    logmsg("[backend] result for '%s': %s\n", req.username,
           result ? "AUTHENTICATED" : "DENIED");

    auth_response_t resp = { PROTO_MAGIC, result };
    write(sock_fd, &resp, sizeof(resp));
    close(sock_fd);
    if (logf) fclose(logf);
    return 0;
}
