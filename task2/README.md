# Task 2 — User Space Malware Analysis Sandbox

## Files
| Path | Purpose |
|---|---|
| `sandbox.c` | Supervisor: forks + execve's the target, runs a watchdog and a resource-monitor thread |
| `test_binaries/loop_forever.c` | Never exits — exercises the time-limit enforcement |
| `test_binaries/malloc_bomb.c` | Grows RSS without bound — exercises the memory-limit enforcement |
| `test_binaries/well_behaved.c` | Normal short-lived program — the control case |
| `test_binaries/ignores_sigterm.c` | Installs a `SIGTERM` handler that does nothing — exercises the SIGKILL fallback |
| `sandbox.log` | Produced at runtime — timestamped evidence of every decision the supervisor made |

## Build
```bash
gcc -Wall -Wextra -pthread -o sandbox sandbox.c
cd test_binaries
gcc -O2 -o loop_forever loop_forever.c
gcc -O2 -o malloc_bomb malloc_bomb.c
gcc -O2 -o well_behaved well_behaved.c
gcc -O2 -o ignores_sigterm ignores_sigterm.c
```

## Run
```bash
./sandbox test_binaries/well_behaved       --time-limit 5  --mem-limit 65536
./sandbox test_binaries/loop_forever       --time-limit 2  --mem-limit 65536
./sandbox test_binaries/malloc_bomb        --time-limit 30 --mem-limit 20480
./sandbox test_binaries/ignores_sigterm    --time-limit 2  --mem-limit 65536
```

## Observed evidence (from a real run, see `sandbox.log`)
```
loop_forever:      ENFORCE: time limit of 2 s exceeded -> SIGTERM pid 645
                    RESULT: terminated by signal 15 (Terminated)

malloc_bomb:        ENFORCE: memory limit exceeded (22996 KB > 20480 KB) -> SIGTERM
                    RESULT: terminated by signal 15, peak RSS = 22996 KB

ignores_sigterm:    ENFORCE: time limit exceeded -> SIGTERM pid 654
                    ENFORCE: child still alive after grace period -> SIGKILL pid 654
                    RESULT: terminated by signal 9 (Killed)
```
The `ignores_sigterm` run is the key piece of evidence for termination
enforcement: the target explicitly ignores `SIGTERM`, and the supervisor
falls back to `SIGKILL` — a signal that cannot be caught, blocked, or
ignored by any process — after the grace period expires.

---

## Analysis and Observation

**1. Why parent–child isolation? Parent terminates child.**
The kernel guarantees a parent can always signal and reap a child it
created (subject to normal permission rules), regardless of what code the
child is running. Because the sandbox never lets the untrusted binary
execute inside the supervisor's own process, no bug or exploit in the
target can touch the supervisor's memory, threads, or open sandbox
control structures — the only interface the child has back to the
supervisor is the exit status the kernel itself reports via `waitpid()`.

**2. Why race-free shared state?**
Two threads (watchdog and resource monitor) both read and can write the
same `sandbox_state_t` concurrently — e.g. both may decide to call
`enforce_termination()` at once. Without synchronisation this is a
textbook data race: two `kill()` calls that are harmless, but writes to
`kill_reason` or `peak_rss_kb` without a lock could tear or corrupt those
values. The mutex around all shared-field writes and the atomic
"child_exited"/"kill_reason_set" flags make the interaction well-defined
regardless of thread scheduling.

**3. Why forced termination?**
"Asking nicely" (`SIGTERM`) assumes the target's signal handling is
well-behaved, which is precisely the assumption a sandbox cannot make
about unknown, possibly hostile code. `SIGKILL` is delivered directly by
the kernel to the process's task struct and cannot be intercepted,
blocked, or deferred, so it is the only mechanism that provides an
unconditional guarantee of termination — demonstrated by
`ignores_sigterm`.

---

## Investigation Questions

**1. Why is process-level isolation preferred over in-process containment for executing untrusted binaries?**
In-process containment (e.g. a library sandbox, seccomp filters applied
inside the same process) still shares one address space and one set of
OS credentials with the code being contained; a single memory-corruption
bug can subvert the containment logic itself. A separate process is
isolated by the kernel's process/memory abstractions from the start, so
the supervisor's monitoring code cannot be corrupted by the thing it is
monitoring.

**2. How does the parent–child process model support monitoring and enforcement?**
The parent holds the child's pid and is the only process (besides root)
automatically permitted to `waitpid()` on it, guaranteeing it learns the
exact moment and cause of exit. The parent can `kill()` the child at any
time, and `/proc/<pid>/status` for that pid is externally readable by the
parent, giving a live, non-cooperative window into resource use.

**3. What security assumptions change when untrusted code is executed via `execve()`?**
Once `execve()` replaces the child's image with the untrusted binary,
that process's memory, threads, and any internal state are entirely
attacker-controlled — no assumption about "the code will call back into
our monitoring hooks" holds any more. All enforcement from that point
onward has to come from outside the process (signals, `/proc`, resource
limits), which is exactly the model `sandbox.c` uses.

**4. How can CPU usage and execution time be measured externally by the supervising process?**
Wall-clock elapsed time is measured directly by the watchdog thread's own
clock. CPU time specifically can additionally be read from
`/proc/<pid>/stat` (fields `utime`/`stime`) or obtained after exit via
`getrusage(RUSAGE_CHILDREN, ...)`, both of which come from the kernel's
own scheduler accounting rather than anything the child reports about
itself.

**5. Why must time-based enforcement be independent of the monitored process's cooperation?**
A hostile or buggy process has no incentive to report accurately, catch
a "please stop" signal, or exit voluntarily; if the enforcement mechanism
depended on the target calling some check-in function, that function is
simply code the target chooses whether to execute. Basing the timeout on
the supervisor's own clock, checked from an entirely separate thread,
makes the limit unconditional.

**6. What role do signals play in enforcing termination policies?**
Signals are the OS-level control channel a process has over another:
`SIGTERM` is a polite, catchable request; `SIGKILL` is delivered and
acted on by the kernel scheduler directly, bypassing the target's own
code entirely, which is why it is the guaranteed fallback in this
sandbox's two-stage termination policy.

**7. Why is concurrency required in a sandbox monitoring system?**
Time-limit enforcement and resource-limit enforcement are both
long-running, blocking-style watches that need to run continuously while
the main thread is also blocked in `waitpid()` waiting for the child to
exit. A single thread cannot simultaneously sleep-poll for a timeout,
poll `/proc` for memory, and block on `waitpid()`; separate threads let
all three run concurrently and react to whichever condition triggers
first.

**8. How can shared state between monitoring threads introduce subtle race conditions?**
If both the watchdog and resource threads read-modify-write
`peak_rss_kb` or decide to enforce termination without a lock, updates
can interleave: one thread's write can be silently overwritten by
another's stale read-modify-write cycle, or two threads can both pass a
"not yet enforced" check and both send kill signals — harmless here, but
in a system that logged a single canonical reason string, an unlocked
write could corrupt or lose one thread's reason entirely, exactly what
`kill_reason_set`/mutex protection in this code prevents.

**9. Why does the C language memory model require atomic operations rather than volatile variables for synchronisation?**
`volatile` only prevents the compiler from caching a value in a register
across accesses in a single thread; it says nothing about memory
ordering or atomicity between threads on real hardware, and the C
standard does not define `volatile` as a synchronisation primitive.
`stdatomic.h` operations (`atomic_int`, `atomic_load`/`atomic_store`)
have a specified memory model with defined happens-before relationships
across threads, which is what actually guarantees one thread sees another
thread's write.

**10. How could timing channels or side effects be used to bypass sandbox restrictions?**
A target could probe wall-clock or CPU-time behaviour (e.g. via
`rdtsc`-like timing of its own operations) to detect that it is running
inside an instrumented/monitored environment and alter its behaviour
(a classic sandbox-evasion technique), or it could attempt to exhaust
resources just under the polling threshold and in bursts between polls,
exploiting the monitor's finite polling interval as a side channel.

**11. Why is understanding these limitations critical in real-world malware analysis?**
A sandbox that can be detected or timed around gives a false sense of
safety — sophisticated malware routinely checks for sandbox artefacts
(timing anomalies, missing hardware, known analysis-tool file paths) and
simply behaves innocuously until it believes it is on a real target;
analysts need to know their sandbox's blind spots (polling granularity,
detectable timing behaviour, what it does and doesn't observe) rather
than treating a clean report as proof of a benign binary.
