#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>

/* Protocol magic byte - backend rejects any message that does not start
 * with this value. This is the first line of "attack resistance": a
 * malformed / spoofed request is dropped before any validation logic runs. */
#define PROTO_MAGIC   0xA5
#define MAX_USER_LEN  64
#define SHM_NAME_LEN  64
#define PASS_BUF_SIZE 128   /* size of the shared-memory password buffer   */

/* Sent frontend -> backend over the UNIX domain socket.
 * NOTE: the password itself is never put in this struct - it only ever
 * travels through the POSIX shared-memory segment named in shm_name. */
typedef struct {
    unsigned char magic;
    char shm_name[SHM_NAME_LEN];
    char username[MAX_USER_LEN];
} auth_request_t;

/* Sent backend -> frontend */
typedef struct {
    unsigned char magic;
    unsigned char result;   /* 0 = reject, 1 = authenticated */
} auth_response_t;

#endif
