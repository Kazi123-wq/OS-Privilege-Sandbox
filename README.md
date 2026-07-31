# ST5039CMD — Programming and Operating Systems — CW1 (Regular)

Implementation work for:
- **Task 1** — Privilege Separation in Password Validation (`/task1`)
- **Task 2** — User Space Malware Analysis Sandbox (`/task2`)

Both tasks are written in C, use real OS-level mechanisms (not
application-level abstractions), and were built and test-run on Linux
(Ubuntu 24.04, glibc 2.39, gcc 13).

## Repo layout
```
task1/
  common.h        common wire format
  frontend.c      unprivileged process
  backend.c       privileged process (setuid target)
  gen_hash.c       helper to create shadow.db entries
  shadow.db        sample local password database
  backend.log      sample run log (privilege drop + peer-cred evidence)
  README.md        build/run instructions + all 12 investigation answers

task2/
  sandbox.c              supervisor / sandbox controller
  test_binaries/         four target binaries used to exercise the sandbox
  sandbox.log            sample run log (all four scenarios)
  README.md              build/run instructions + all 11 investigation answers
```

## How to use this for your submission
1. **Read each task's own `README.md` first** — it has exact build
   commands, run examples, and written answers to every investigation
   question, which form the backbone of the written report.
2. Rebuild and re-run everything yourself, capture your own
   `backend.log` / `sandbox.log`, and take screenshots — a marker
   expects to see *your* evidence of execution, not just source code.
3. Push this whole folder to a **public** GitHub repository as the
   brief requires, with this README (or your own) explaining how to
   navigate Task 1 and Task 2.
4. Expand the investigation-question answers in each README into your
   2000-word (Task 1) / 3000-word (Task 2) written report, adding your
   own screenshots/log excerpts as evidence and your own academic
   references (books, RFCs, man pages, research papers) — the brief
   marks References (5%) and Format (5%) separately, and plagiarism
   checks apply to AI-assisted content too, so rewrite this into your
   own voice rather than submitting it verbatim.
5. If you use AI tools anywhere in your workflow, the brief requires
   you to cite that use — check your module's academic integrity
   policy for the expected citation format.

## Quick start
```bash
# Task 1
cd task1
gcc -Wall -Wextra -o frontend frontend.c
gcc -Wall -Wextra -o backend  backend.c -lcrypt
gcc -o gen_hash gen_hash.c -lcrypt
./gen_hash alice SecurePass123 > shadow.db
./frontend

# Task 2
cd ../task2
gcc -Wall -Wextra -pthread -o sandbox sandbox.c
cd test_binaries
gcc -O2 -o loop_forever loop_forever.c
gcc -O2 -o malloc_bomb malloc_bomb.c
gcc -O2 -o well_behaved well_behaved.c
gcc -O2 -o ignores_sigterm ignores_sigterm.c
cd ..
./sandbox test_binaries/loop_forever --time-limit 2 --mem-limit 65536
```
