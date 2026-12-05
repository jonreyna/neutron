# Benchmarks

These are measurements against the live Proton Drive service, on a throwaway account. Each section says what was run and what it showed. Newer results go at the top.

## 2026-12-04: a paid account, head to head with the official CLI

The same tests as the first benchmark, run on my own Proton account (the paid Visionary plan) instead of the free throwaway account, to see whether its rate limits differ. Both tools ran one at a time, so they never shared the account's limit.

**Setup:**

- neutron built from 779bc21 (writer format 2, with the media type fix in jonreyna/neutron#35).
- The official CLI was `cli-drive@0.9.0+75612299` (SDK `js@0.22.2`), run with `--skip-thumbnails`, `-f skip` and `-d merge`, so it never prompts.
- The sample is the 5,200 files in 350 folders (59.7 MiB) from the format 2 benchmark below, the first 5,200 files of `/usr/include` in sorted order. The folder test is the same 1,110 empty folders.
- Same machine, Go version and measurements as the first benchmark. Each neutron upload started from an empty manifest store. Every number is from one run.

### Upload 5,200 small files

| Tool | Settings | Time | Files a minute | `429`s | Peak RSS | CPU (user) |
|---|---|---|---|---|---|---|
| neutron | 12 file workers, the default then | 12m 28s | 417 | 0 | 71 MiB | 24.5 s |
| neutron | `--concurrency-files 32` | **5m 35s** | **932** | 10 | 85 MiB | 23.6 s |
| neutron | `--concurrency-files 64` | 9m 48s | 531 | 13 | 101 MiB | 24.6 s |
| official CLI | defaults | 10m 48s | 482 | not reported | 335 MiB | 64.8 s |

The paid account's limit is higher. With 32 file workers neutron uploaded 932 files a minute, about twice the 453 that 32 workers reached on the throwaway account. 64 workers drew more `429`s, and backing off from them made the run slower than with 32. The official CLI finished this time, a little faster than neutron with 12 workers and at half the speed of 32 workers. It used four to five times the memory and 2.6 times the CPU of either neutron run.

### Run again with nothing changed

| Tool | Time | Peak RSS |
|---|---|---|
| neutron | **5.8 s** | 29 MiB |
| official CLI | stopped after 45 minutes, unfinished | 406 MiB |

neutron compares the tree with its manifest store, so it uploaded nothing and finished in 5.8 s. The official CLI has no local state. It skips files with the same content, but it was still checking after 45 minutes, with nothing written to its output, and was stopped. This is the same behavior that kept the CLI busy for hours after each restart of my home directory backup.

### Create 1,110 empty folders

| Tool | Time | Folders a minute | Peak RSS |
|---|---|---|---|
| neutron | **52 s** | 1,277 | 42 MiB |
| official CLI | 5m 04s | 219 | 171 MiB |

### Download everything again

| Tool | Command | Time | Files a minute | Peak RSS |
|---|---|---|---|---|
| neutron | `restore` (12 file workers, 8 folder workers) | **5m 02s** | 1,032 | 55 MiB |
| official CLI | `filesystem download` | 14m 18s | 364 | 322 MiB |

Both downloads matched the sample byte for byte (`diff -r`).

Later the same day, after sizing `restore`'s pace gate to match `--concurrency-files` (built from 050d9db), `restore` was measured at 12, 32, and 64 file workers (8 folder workers) against a fresh upload of the same 5,200 files from `/usr/include` (59.1 MiB in 356 folders):

| Settings | Time | Files a minute | Peak RSS | CPU (user) |
|---|---|---|---|---|
| 12 file workers (default) | 3m 07s | 1,664 | 51.1 MiB | 20.5 s |
| `--concurrency-files 32` (run 1 / run 2) | 4m 20s / 3m 09s | 1,200 / 1,651 | 187.9 / 52.9 MiB | 22.5 / 22.1 s |
| `--concurrency-files 64` (run 1 / run 2) | **1m 52s / 2m 18s** | **2,793 / 2,264** | 54.9 MiB (run 2) | 21.1 / 43.3 s |

Every restore matched the source byte for byte (`diff -rq`). 32 file workers didn't beat 12, while 64 reached 2,264 to 2,793 files a minute (6.2× to 7.7× the official CLI) at about 55 MiB RSS. `restore` keeps 12 file workers as the safe default for both free and paid accounts, and `--concurrency-files 64` is available when restoring a large tree on a paid account.

### Watch soak

`neutron watch` ran on a 289-file fixture while the soak script made 330 random changes in 15 minutes (the same mix as the first soak). Peak RSS was 62 MiB, and CPU about 1 s.

One delete didn't reach Drive. A file deleted 20 seconds after its folder was renamed stayed in Drive and in the manifest store. `sync --dry-run --delete` didn't show it, because a dry run skips the delete pass altogether. A real `sync --delete` trashed it, and `watch` would have caught it at its next full reconcile (every 6 hours by default). Both are fixed: the dry run in jonreyna/neutron#40 and the missed delete in jonreyna/neutron#41, where a folder created just before its parent was renamed never got a watch.

A second soak with both fixes (built from 2d6e682) made 350 random changes in 15 minutes, 43 of them folder renames or new folders with files. Peak RSS was 63 MiB, and CPU about 3 s. `watch` logged no warnings, `sync --dry-run --delete` afterward found nothing to upload or trash, and a restore matched the folder byte for byte (450 files).

The official CLI then downloaded the same Drive folder: 507 items, exactly the 450 files and 56 folders plus the folder itself, so no stray drafts. Every file matched the source. A 6 MiB file (two blocks) uploaded by neutron also downloaded through the CLI with a matching SHA-1.

### Against the targets

| Target | Result |
|---|---|
| At least 200 folder creates a minute | Met: 1,277. |
| At least 25 small-file uploads a minute | Met: 417 with 12 file workers, 932 with 32, the default now. |
| At least 5× the official CLI | Met for folders (5.8×) and for a run with nothing changed (more than 450×). Not met for a first upload of small files: 1.9× with 32 workers. Downloads are 2.8×. |
| Peak RSS under 400 MiB | Met: 101 MiB at most. |
| No sustained `429`s and no CAPTCHA | Met: none with 12 file workers, and 10 brief ones with 32. The browser sign-in avoided the CAPTCHA that password sign-in got. |
| A re-run with nothing changed finishes in minutes | Met: 5.8 s. |

## 2026-12-03: node keys locked like Proton's clients

Writer format 2 locks node keys with S2K count byte 96 (65,536 octets of SHA-256), the count on every node key that the web app and the official CLI upload. Format 1 used 224 (16,777,216 octets), so every new file and folder cost two 16 MiB SHA-256 runs. That was most of the CPU gap with the official CLI in the first benchmark below.

Both builds uploaded the same 5,200 files in 350 folders (59.7 MiB, the first 5,200 files of `/usr/include` in sorted order), one after the other, each from an empty store into a new folder, with nothing else running on the machine. Setup is otherwise as below.

| Build | Time | Files a minute | `429`s | Peak RSS | CPU (user) | CPU per file |
|---|---|---|---|---|---|---|
| main at b1e4e46 (format 1, count 224) | 9m 58s | 522 | 5 | 87 MiB | 1,530 s | 294 ms |
| 421f9bd (format 2, count 96) | 8m 44s | 596 | 2 | 68 MiB | 39 s | 7.5 ms |

The official CLI's spot check downloaded 50 sampled files from the format 2 run with matching SHA-1.

CPU time for the format 1 build varies a lot from run to run on this laptop: the first benchmark's 431 s for a similar sample was much lower. The format 2 build is far below either.

## 2026-12-03: first live benchmark and watch soak

**Setup:**

- neutron built from 80c7302 (jonreyna/neutron#27), with default settings unless a row says otherwise.
- The official CLI was `cli-drive@0.9.0+75612299`, run with `--skip-thumbnails` and conflict strategies set so it never prompts.
- Machine: Intel Core i9-9880H (8 cores, 16 threads), 16 GB RAM, Linux 7.2, Go 1.27.4, on a home connection.
- Each neutron run started from an empty manifest store and uploaded into a new folder.
- Peak RSS and CPU time come from `getrusage` on the finished process. Rate limits are the HTTP `429` responses that neutron's `--bench` output counts.

### Initial upload of 5,200 small files

The sample is 5,200 files in 429 folders (54.5 MiB), copied from `/usr/include` with no symlinks. The official CLI was stopped after 10 minutes, and its partial upload was counted by restoring it with neutron. Every file it uploaded restored with matching SHA-1.

| Tool | Settings | Done | Time | Files a minute | `429`s | Peak RSS | CPU (user) |
|---|---|---|---|---|---|---|---|
| neutron | 12 file workers, the default then | 5,200 files, 428 folders | 12m 17s | 423 | 0 | 71 MiB | 431 s |
| neutron | `--concurrency-files 32` | 5,200 files, 428 folders | 11m 29s | 453 | 16 | 84 MiB | 444 s |
| official CLI | stopped at 10 minutes | 4,052 files, 391 folders | 10m 00s | 405 | not reported | 321 MiB | 50 s |

### 1,110 empty folders

The tree is 10 × 10 × 10 empty folders under 10 top-level folders. The official CLI was stopped after 5 minutes.

| Tool | Done | Time | Folders a minute | `429`s | Peak RSS |
|---|---|---|---|---|---|
| neutron | 1,110 folders | 43 s | 1,557 | 0 | 50 MiB |
| official CLI | 912 folders | 5m 00s | 182 | not reported | 166 MiB |

### Re-run with nothing changed

A second `neutron sync` of the 5,200-file sample took 7.0 s. Comparing the tree with the manifest took 1.5 s, with no uploads; login and the state snapshot upload took the rest.

### Watch soak

`neutron watch` ran on a 614-entry fixture while a script made random changes every 0.5 to 4 seconds: appends, editor-style saves, creates, deletes, file renames and moves, folder renames, folders moved in with files already inside, and slow writers.

- The first run, 30 minutes long, made 726 changes. Afterward, 3 files were missing from Drive and 3 were stale. The causes were two watch bugs and a sync bug, all fixed in jonreyna/neutron#27.
- The second run, 15 minutes on the fixed build, made 335 changes: 276 uploads, 91 moves and 31 deletes, with no warnings. RSS was about 56 MB, and CPU about 3.6% of one core.
- After the second run:
  - `sync --dry-run` found nothing left to do (644 files unchanged).
  - A full `restore` matched the source byte for byte, with matching mtimes.
  - `TestSpotCheck` downloaded 50 sampled files through the official CLI with matching SHA-1.

### Against the targets

| Target | Result |
|---|---|
| At least 200 folder creates a minute | Met: 1,557. |
| At least 25 small-file uploads a minute | Met: 423 with 12 file workers. |
| At least 5× the official CLI | Met for folders (8.5×). Not met for small files on this sample: the CLI reached 405 files a minute in its first 10 minutes. Both are close to the account's limit, since 32 file workers drew `429`s at 453 a minute. The CLI's slowdown in the earlier home-directory attempt (about 5 files a minute) came on a much larger tree, and this sample doesn't reproduce it. |
| Peak RSS under 400 MiB | Met at this size: 84 MiB at most. Not yet measured on a tree with millions of files. |
| No sustained `429`s and no CAPTCHA | Met: none with 12 file workers, and 16 brief ones with 32. |
| A re-run with nothing changed finishes in minutes | Met: 7 s. |

### Open questions

- **neutron uses about seven times the CPU per file of the official CLI:** about 85 ms against 12 ms. It hasn't been profiled yet. The likely cause is the iterated S2K that locks each new node key. *(Answered above: it was the S2K count.)*
- **`restore` is slow.** It restored the CLI's 4,052 files at about 90 files a minute, and listed 913 empty folders in 3.6 minutes. It reads one folder at a time.
