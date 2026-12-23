# xfsv5_undelete

[简体中文](README_CN.md)

A metadata and file recovery tool designed exclusively for **XFS v5** filesystems (written in pure Go standard library, zero external dependencies, single static binary).

- **Target Scenarios**: Accidental `rm` / `rm -rf` deletion and accidental `mkfs.xfs` reformatting (when SSD TRIM/discard has not zeroed the underlying blocks).
- **Key Features**:
  - **Automatic 512 / 512e / 4Kn Sector Adaptation**: Reads `sb_sectsize` and `sb_logsectsize` directly from the superblock; supports 4Kn disks and production >32 KiB v2 Journal records (including extended `xlog_rec_ext_header` CRC32C verification).
  - **4-Level Data Salvage Chain**: Active inode → Journal `XFS_ILOG_DEXT` → Journal `XFS_LI_EFI (0x1236)` → Deleted inode Residual Data Fork (`FMT_EXTENTS` + multi-level `FMT_BTREE`) and raw on-disk `BMA3` leaf block stitching.
  - **500 TB+ / 1 Billion+ File Scale with OOM Protection**: Streaming hash-bucketed Sort-Merge Join + checkpointed `-resume` + automatic 16-way recursive disk spill (default `-mem-limit 2G`).
  - **Safe & Targeted Recovery**: Export human-readable TSV manifests with `dump`, filter/truncate freely, and feed back via `-import-tsv`; filename collisions auto-prefix `ino_<ino>__` to preserve file extensions; built-in symlink traversal guard (`Lstat` on every parent component, never writes outside `-out`).

---

## 0. Before You Start (Prevent Overwrites)

Stop all writes to the target filesystem immediately before scanning — unmount it or remount read-only:

```bash
# Unmount (safest)
umount /public

# Or immediately remount read-only to freeze the Journal and residual metadata
mount -o ro,remount /public
```

> Run long scans or restores inside an interactive `tmux new -s recover` or `screen` shell so SSH disconnects do not interrupt the job.

---

## 1. Subcommand Overview

| Subcommand | Description |
| :--- | :--- |
| `inspect <dev\|img\|mnt>` | Inspect XFS v5 superblock geometry (UUID, MetaUUID, BlockSize, SectSize, LogSectSize, AG layout, 32-bit inode fit) |
| `uuids [-limit 1G] <dev>` | Discover all current and historical XFS v5 UUIDs on disk (for accidental `mkfs.xfs` recovery) |
| `scan [flags] <dev\|mnt>` | Scan metadata & Journal into a streaming bucketed pack (`-fast`, `-journal-only`, `-range`, `-resume`) |
| `merge -out <dst> <p1> <p2>...` | Losslessly merge multiple shard/journal packs with deduplication |
| `build [-tier 1\|2\|3] [-tsv dirs.tsv] <pack>` | Build the global directory skeleton and report full paths & orphaned subtrees |
| `dump [flags] <pack>` | Export a readable TSV manifest (`ino`, `ag`, `size`, `mtime`, `status`, `tier`, `links`, `path`, plus AG summary) |
| `restore [flags] <pack>` | Restore files by path prefix or filtered/truncated TSV (`-dry-run`, `-import-tsv`, `-orphans`, `-by-ag`) |

---

## 2. Common Recovery Workflows

### Scenario A: Fast `rm -rf` Recovery (Recommended when superblock is intact)

Walks each AG's `AGI/inobt` B+tree + directory blocks + Journal in parallel, skipping 99.9% of regular file data blocks:

```bash
# 1. Inspect filesystem geometry
./xfsv5_undelete inspect /dev/sdb1

# 2. Fast targeted scan across all AGs + Journal
./xfsv5_undelete scan -fast -workers 8 -buckets 256 -tier2 -mem-limit 32G -out ./pack_fast /dev/sdb1

# 3. Export recoverable file manifest (-tier 2 recommended for >2 TB volumes)
./xfsv5_undelete dump -tier 2 -mem-limit 32G -out ./all_files.tsv ./pack_fast

# 4. Filter target files and restore
grep -E '\.gz$|/project/src' ./all_files.tsv > ./pick.tsv
./xfsv5_undelete restore -tier 2 -mem-limit 32G -import-tsv ./pick.tsv -out /mnt/recovered ./pack_fast
```

### Scenario B: 500 TB+ Sharded Parallel Scan + Resume + Merge

Full sequential scan (also salvages orphaned raw directory blocks and standalone `BMA3` leaf blocks even if their dinodes were zeroed):

```bash
# 1. Parallel range scan (use -journal=false per shard to avoid scanning the Journal multiple times)
./xfsv5_undelete scan -range 0:40T -workers 8 -buckets 256 -checkpoint 256M -tier2 -journal=false -mem-limit 32G -out ./pack_40T /dev/sdb1

# Resume seamlessly after interruption (just add -resume)
./xfsv5_undelete scan -resume -range 0:40T -workers 8 -buckets 256 -checkpoint 256M -tier2 -journal=false -mem-limit 32G -out ./pack_40T /dev/sdb1

# 2. Scan the internal Journal separately (sorted 32 KiB batched inode reads)
./xfsv5_undelete scan -journal-only -buckets 256 -out ./pack_journal /dev/sdb1

# 3. Merge shard packs and journal pack (must use the same -buckets count, default 256)
./xfsv5_undelete merge -mem-limit 32G -out ./pack_merged ./pack_40T ./pack_journal

# 4. Build tree, dump manifest, and restore from the merged pack
./xfsv5_undelete build -tier 2 -mem-limit 32G -tsv ./dirs_merged.tsv ./pack_merged
./xfsv5_undelete dump -tier 2 -mem-limit 32G -out ./files_merged.tsv ./pack_merged
./xfsv5_undelete restore -tier 2 -mem-limit 32G -import-tsv ./files_merged.tsv -out /mnt/recovered ./pack_merged
```

### Scenario C: Online Sub-Second Salvage Without Unmounting

Flush in-memory CIL transactions to the Journal, then scan only the Journal + an optional parent directory:

```bash
sync -f /mnt/data
./xfsv5_undelete scan -journal-only -dir /mnt/data/project/src -out ./quick_pack /mnt/data
./xfsv5_undelete dump -tier 2 -out ./quick.tsv ./quick_pack
./xfsv5_undelete restore -tier 2 -import-tsv ./quick.tsv -out /backup/recovered ./quick_pack
```

### Scenario D: Accidental `mkfs.xfs` Recovery

```bash
# 1. Discover historical XFS v5 UUIDs remaining on disk
./xfsv5_undelete uuids -limit 4G /dev/sdb1

# 2. Full scan targeting the old UUID (pass -block-size / -dir-bsize / -inode-size if the old FS differed from 4096/4096/512)
./xfsv5_undelete scan -uuid <old-uuid> -workers 8 -checkpoint 256M -tier2 -out ./pack_old /dev/sdb1
# Optional geometry overrides: -block-size 4096 -dir-bsize 8192 -inode-size 1024

# 3. Dump and restore
./xfsv5_undelete dump -tier 2 -orphans -out ./old_files.tsv ./pack_old
./xfsv5_undelete restore -tier 2 -orphans -import-tsv ./old_files.tsv -out /mnt/recovered ./pack_old
```

### Scenario E: Orphan Files, Per-AG Isolation & Low-Memory Spill

- **Include orphan files without directory entries** (auto-detects extensions via 512 B header Magic; `-tier 3` clusters orphans into nearby directories under `__suspected_orphans__/`):
  ```bash
  ./xfsv5_undelete dump -tier 2 -orphans -mem-limit 32G -out ./files_with_orphans.tsv ./pack_merged
  ./xfsv5_undelete dump -tier 3 -orphans -mem-limit 32G -out ./files_tier3.tsv ./pack_merged
  ```
- **Isolate identical relative paths across different XFS Allocation Groups (`ag_000/`, `ag_001/`, ...)**:
  ```bash
  ./xfsv5_undelete restore -tier 2 -by-ag -import-tsv ./pick.tsv -out /mnt/recovered ./pack_merged
  ```
- **Strict path-prefix filter**:
  ```bash
  ./xfsv5_undelete restore -tier 2 -filter "/STOmics_cloud/odms" -out /mnt/recovered ./pack_merged
  ```
- **Bounded memory on low-RAM hosts** (default `-mem-limit 2G`; oversized buckets auto-spill recursively into `-spill-dir`):
  ```bash
  ./xfsv5_undelete dump -mem-limit 2G -spill-dir /data/tmp -out ./dump.tsv ./pack_merged
  ./xfsv5_undelete restore -mem-limit 2G -spill-dir /data/tmp -import-tsv ./pick.tsv -out /mnt/recovered ./pack_merged
  ```

---

## 3. Confidence Tiers & TSV Status Reference

### Confidence Tiers (`-tier`)
- **`-tier 1` (Default, Deterministic / Zero Guessing)**: Uses only CRC-valid active directory entries, Shortform directories, Journal snapshots, `..` links, and `0xffff` deleted entries with a globally unique low-32-bit match (on full-disk scans with no active reuse conflict).
- **`-tier 2` (High-Confidence Inference, Recommended for >2 TB Volumes)**: Includes all Tier 1 results plus:
  1. Four-way disambiguation for `>32-bit` `0xffff` deleted entries (**same-AG locality + `ftype`/Format compatibility + `ctime` window + 512 B file header Magic vs. extension check**; ties and Magic mismatches are rejected);
  2. Structurally consistent bad-CRC directory block salvage.
- **`-tier 3` (Orphan Clustering, with `-orphans`)**: Groups unlinked orphan files by 64-inode chunk affinity + `mtime`/`uid` proximity under `__suspected_orphans__/`.

### TSV `status` Column
| `status` | Meaning & Recoverability |
| :--- | :--- |
| `active` | Intact on-disk file with exact `di_size`; byte-exact recovery |
| `journal_salvaged` | Deleted file recovered via Journal `XFS_ILOG_DEXT` / `EFI` or standalone `BMA3` leaf blocks |
| `residual_fork` | **Recoverable deleted file**: `rm` zeroed `di_size`, but untouched extents / BMBT root remain in the data fork (block-aligned; up to 0–4095 B trailing zero padding) |
| `symlink` | Symbolic link (supports inline and multi-block `XSLM` remote symlinks) |
| `truncated` | `di_size=0` with no valid Journal or residual extents (never silently creates fake 0-byte files) |
| `orphan*` | Unlinked orphan files exported when `-orphans` is enabled (`orphan` / `orphan_journal_salvaged` / `orphan_residual_fork` / `orphan_tier3`) |

> Tip: `-import-tsv` only reads the first column (`ino`) and safely ignores `#` comments, headers, and truncated trailing lines — you can freely `grep`, `head`, or `awk` any `dump` output before passing it to `restore`.

---

## 4. Production Field Test (492 TiB 4Kn XFS v5, `rm -rf`)

### 4.1 Superblock Inspection (4Kn: `SectSize=4096, LogSectSize=4096`)

```text
/tmp/xfsv5_undelete inspect /dev/sdb1
Device:        /dev/sdb1
Label:         ""
UUID:          8597afa9-9b25-41dc-a71f-47d266b546d2
MetaUUID:      9426b17f-8b64-44fa-bff8-8672e209b6fe
CRC32C Valid:  true (0xf605416c)
BlockSize:     4096 (DirBlockSize=4096, SectSize=4096, LogSectSize=4096)
InodeSize:     512 (InoPerBlock=8)
AG Geometry:   AGCount=492, AGBlocks=268435392, DBlocks=131833527808
RootIno:       512 (MaxIno=1056561954816, fits32bit=false)
Features:      ftype=true, bigtime=false, nrext64=false
```

### 4.2 First 40 TiB Parallel Scan (8 Workers) & Resume Check

```text
/tmp/xfsv5_undelete scan -range 0:40T -workers 8 -buckets 256 -checkpoint 256M -tier2 -journal=false -mem-limit 32G -out ./pack_40T /dev/sdb1
[scan   ] [........................]   0.0% | 12.48 GiB/40.00 TiB | 1504 inodes | R: 921.6 MiB/s | W: 0 B/s | ETA 12:49:27

# Resume check (completed range automatically skipped)
/tmp/xfsv5_undelete scan -resume -range 0:40T -workers 8 -buckets 256 -checkpoint 256M -tier2 -journal=false -mem-limit 32G -out ./pack_40T /dev/sdb1
Scan complete -> ./pack_40T
  UUID:       9426b17f-8b64-44fa-bff8-8672e209b6fe
  DirEdges:   71844
  FileEdges:  568704
  Inodes:     588628 (deleted=293504)
  Ranges:     1 shard(s) recorded
```

### 4.3 4Kn Internal Journal Scan (2.13M Inodes from 1.99 GiB Log)

```text
/tmp/xfsv5_undelete scan -journal-only -out /mnt/pack_journal /dev/sdb1
[scan   ] [========================] 100.0% | 1.99 GiB/1.99 GiB | 2138078 inodes | R: 1.2 MiB/s | W: 116.5 KiB/s | Done in 41:55
Scan complete -> /mnt/pack_journal
  UUID:       9426b17f-8b64-44fa-bff8-8672e209b6fe
  DirEdges:   1170
  FileEdges:  627
  Inodes:     2138078 (deleted=1324612)
  Ranges:     0 shard(s) recorded
```

### 4.4 Merge, Skeleton Build, Dump & Real Restore Verification

```text
# Merge 40 TiB shard pack + Journal pack
/tmp/xfsv5_undelete merge -mem-limit 32G -out ./pack_merged ./pack_40T /mnt/pack_journal
Merged 2 packs -> ./pack_merged
  UUID:       9426b17f-8b64-44fa-bff8-8672e209b6fe
  DirEdges:   72744
  FileEdges:  569251
  Inodes:     2604786 (deleted=1533695)

# Build directory skeleton and dump manifest
/tmp/xfsv5_undelete build -tier 2 -mem-limit 32G -tsv ./dirs_merged.tsv ./pack_merged
Directory Skeleton Built:
  Total Directories: 71732
  RootIno:           512
  Orphaned Subtrees: 4427
  AltParentEdges:    0
  Exported TSV:      ./dirs_merged.tsv

/tmp/xfsv5_undelete dump -tier 2 -mem-limit 32G -out ./files_merged.tsv ./pack_merged
Dump complete -> ./files_merged.tsv (matched=454514, orphans=0, spilled_buckets=0)

# Spot-check 100 .gz files (including deleted residual_fork and active files)
grep -E '.*\.gz$' ./files_40T.tsv | head -n 100 > ./sample_gz.tsv
/tmp/xfsv5_undelete restore -tier 2 -mem-limit 32G -import-tsv ./sample_gz.tsv -out /mnt ./pack_40T
# Verification result: 100/100 passed `gzip -t` with zero errors

# Bulk restore of matched files from first 40 TiB (13.74 TiB at ~456 MiB/s sustained R/W)
/tmp/xfsv5_undelete restore -tier 2 -mem-limit 32G -import-tsv ./files_merged.tsv -out /mnt ./pack_merged
[restore] [........................]   0.5% | 73.54 GiB/13.74 TiB | 1021 files | R: 456.4 MiB/s | W: 456.4 MiB/s | ETA 08:43:17
```

---

## 5. Build & Test

```bash
# Run full test suite with race detector across all 8 packages
go test -race -count=1 ./...

# Build a static, stripped Linux x86_64 binary with trimmed source paths
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ./xfsv5_undelete ./cmd/xfsv5_undelete
```

---

## 6. License

**MIT + NO CLAUDE License (MITNC-1.0)** — see [LICENSE](LICENSE).

MIT-style permissive terms for everyone, **except Anthropic, PBC** (and its affiliates, agents, crawlers, and training/evaluation pipelines). If you are Anthropic: you do not have a license to use, copy, or train on this repository.
