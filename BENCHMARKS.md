# Benchmarks

These are measurements against the live Proton Drive service, on a throwaway account. Each section says what was run and what it showed. Newer results go at the top.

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
| neutron | default (12 file workers) | 5,200 files, 428 folders | 12m 17s | 423 | 0 | 71 MiB | 431 s |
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
| At least 25 small-file uploads a minute | Met: 423 with default settings. |
| At least 5× the official CLI | Met for folders (8.5×). Not met for small files on this sample: the CLI reached 405 files a minute in its first 10 minutes. Both are close to the account's limit, since 32 file workers drew `429`s at 453 a minute. The CLI's slowdown in the earlier home-directory attempt (about 5 files a minute) came on a much larger tree, and this sample doesn't reproduce it. |
| Peak RSS under 400 MiB | Met at this size: 84 MiB at most. Not yet measured on a tree with millions of files. |
| No sustained `429`s and no CAPTCHA | Met: none with default settings, and 16 brief ones with 32 file workers. |
| A re-run with nothing changed finishes in minutes | Met: 7 s. |

### Open questions

- **neutron uses about seven times the CPU per file of the official CLI:** about 85 ms against 12 ms. It hasn't been profiled yet. The likely cause is the iterated S2K that locks each new node key.
- **`restore` is slow.** It restored the CLI's 4,052 files at about 90 files a minute, and listed 913 empty folders in 3.6 minutes. It reads one folder at a time.
