# Task 1 — Privilege Separation in Password Validation

## Files
| File | Purpose |
|---|---|
| `common.h` | Shared wire-format struct + protocol magic byte |
| `frontend.c` | Unprivileged process: reads credentials, owns the shared memory, launches the backend |
| `backend.c` | Privileged process: drops privileges, validates the password, never touches the terminal |
| `gen_hash.c` | Helper to generate a `username:hash` line for `shadow.db` using `crypt()` |
| `shadow.db` | Local stand-in for `/etc/shadow` (SHA-512 crypt hashes) |
| `backend.log` | Produced at runtime — evidence of privilege drop, peer-cred checks, decisions |

## Build
```bash
gcc -Wall -Wextra -o frontend frontend.c
gcc -Wall -Wextra -o backend  backend.c -lcrypt
gcc -o gen_hash gen_hash.c -lcrypt
./gen_hash alice SecurePass123 > shadow.db
```

## Run
```bash
./frontend
Username: alice
Password: SecurePass123      # not echoed
Result: ACCESS GRANTED
```

## Deploying with a real privilege boundary
In this container the code runs as a single non-root user, so `setresuid()`
is a no-op verified in the log (`real=effective=saved`). To see an actual
root→user privilege drop, install `backend` setuid-root on a machine you
control:
```bash
sudo chown root:root backend
sudo chmod 4755 backend
```
`frontend` still runs as the normal user; when it `execve()`s `backend`,
the kernel raises `backend`'s effective uid to 0 for exactly the code
between process start and the `setresuid()` call, which is the smallest
possible privileged window.

## Verifying the shared-memory clear survives compilation ("Disassembly")
A plain `memset()` on a buffer that is never read again afterwards is a
classic target for dead-store elimination by the optimizer — the compiler
can legally delete it. We use `explicit_bzero()` instead, which glibc
guarantees is never optimised away. Verify with:
```bash
objdump -d frontend | grep "call.*explicit_bzero"
objdump -d backend  | grep "call.*explicit_bzero"
```
Both calls are present in the compiled binaries (confirmed during testing),
proving the secret-wiping code path actually exists in the executable and
was not silently discarded.

---

## Investigation Questions

**1. Why is it insecure for a single process to receive user input and access sensitive authentication data on a Linux system?**
A single process that both parses untrusted input and holds a secret (or
the privilege to check one) puts every line of its input-handling code
inside the trust boundary. Any bug in that code — a buffer overflow, a
format-string bug, an injection flaw — is immediately a bug with access to
the secret. Splitting the two roles across processes means an attacker
who compromises the input-handling code lands in a process that,
architecturally, cannot read the secret or exercise elevated privilege at
all.

**2. How can least privilege be enforced at the OS level using multiple processes rather than threads?**
Threads share one address space, one uid/euid, and one file-descriptor
table, so there is no OS-enforced boundary between "handles input" and
"holds the secret" — a bug in one thread can read another thread's memory
directly. Separate processes each get their own address space and their
own credential set enforced by the kernel; `setresuid()` in one process
has no effect on the other. Privilege separation therefore relies on
process, not thread, boundaries.

**3. What risks remain if privilege dropping is incorrectly implemented?**
Using `seteuid()` instead of `setresuid()` only changes the effective
uid and leaves the saved uid at the old (privileged) value, so the
process can call `seteuid(0)` again later — the drop is not permanent.
Dropping supplementary groups incorrectly, dropping in the wrong order
(e.g. dropping gid after uid, when the process no longer has permission
to change gid), or dropping too late (after already touching attacker
input) all leave a window where code executes with more privilege than
intended.

**4. How can two independent processes securely exchange authentication requests and results without exposing sensitive data to unauthorized processes?**
A UNIX domain socket created via `socketpair()` before `fork()` is only
reachable by processes that inherit the file descriptor — it has no path
in the filesystem for an unrelated process to `connect()` to, unlike a
named socket. Combined with `SO_PEERCRED` to confirm the identity of
whoever holds the other end, and a small fixed-format message struct
that is rejected outright if malformed, the channel is restricted to
exactly the two processes that were meant to talk.

**5. Why are UNIX domain sockets preferable to network sockets for local privileged communication?**
UNIX domain sockets never leave the kernel's local IPC path — there is no
network stack, no possibility of a remote attacker on the wire, and the
kernel can supply `SO_PEERCRED` (the real pid/uid/gid of the peer),
which has no TCP/IP equivalent. A TCP socket bound to localhost is still
reachable by anything on the host that can open a socket to that port.

**6. What OS mechanisms allow controlled sharing of data between processes without violating isolation?**
POSIX shared memory (`shm_open`/`mmap`) lets two processes map the same
physical pages while everything else about their address spaces stays
private; the sharing is explicit, opt-in, and revocable (`shm_unlink`).
Combined with `mlock()` to keep the page out of swap, this is more
controlled than, say, passing the secret through an environment variable
or command-line argument, both of which are visible system-wide via
`/proc/<pid>/environ` and `/proc/<pid>/cmdline`.

**7. How can a process permanently relinquish root privileges after startup, and why must this be irreversible?**
`setresuid(uid, uid, uid)` sets the real, effective, **and saved** uid to
the same unprivileged value in one atomic call. Because the saved uid is
also overwritten, there is no privileged value left anywhere in the
process's credential set to `setuid()` back to — the drop cannot be
undone even if the process is later compromised. This matters because
the backend spends nearly all of its lifetime handling attacker-reachable
input; if privilege could be silently regained, that entire lifetime
would be back inside the trust boundary.

**8. What observable system indicators can be used to verify that privilege dropping succeeded?**
`geteuid()`/`getresuid()` from inside the process, and independently,
`/proc/<pid>/status` (`Uid:` line, showing real/effective/saved/fs uid)
read from outside the process — both used in `backend.c` and logged to
`backend.log` before and after the drop, so the before/after values can
be diffed as evidence.

**9. How would an attacker benefit if a process unintentionally retained elevated privileges?**
Any subsequent vulnerability in that process — a parsing bug, an
injected command, an unchecked file path — would execute with root
privilege instead of a normal user's privilege, turning what should be a
contained bug into full system compromise (arbitrary file read/write,
the ability to load kernel modules, kill any process, etc.).

**10. Why is clearing sensitive data from memory a security requirement even after authentication is complete?**
The password remains readable in RAM until it is overwritten, which
means it can be recovered via a core dump, a `/proc/<pid>/mem` read by
another process with sufficient privilege, or a memory-disclosure bug
elsewhere in the same process, for as long as it lingers. Clearing it as
soon as it is no longer needed shrinks that exposure window to the
minimum possible.

**11. Why can standard memory clearing functions be unreliable according to the C language memory model?**
The C standard only guarantees observable behaviour with respect to a
program's inputs/outputs; a `memset()` on a local buffer that is never
read again afterwards has no observable effect, so a conforming
optimizing compiler is permitted to eliminate it as a dead store — the
"clear" never actually happens at runtime even though the source code
is correct.

**12. How does the use of explicit memory primitives mitigate this risk?**
`explicit_bzero()` (and similar primitives such as `memset_s()`) are
specified by the library to always perform the write, using compiler
barriers or non-inlinable calls that the optimizer is not permitted to
remove, regardless of whether the buffer is "dead" afterwards. This
project verifies the calls survive compilation by disassembling the
binaries (see above) rather than trusting the source code alone.
