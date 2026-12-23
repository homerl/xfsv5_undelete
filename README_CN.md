# xfsv5_undelete

面向 **XFS v5** 文件系统的元数据与文件恢复工具（Go 纯标准库实现，无外部依赖，单静态二进制）。
每年遇到多起xfs误删的案例，脚本恢复起来耗时耗力。感谢Google Gemini和Qwen 3.8 27B的帮助完成了这个项目。   

- **专注场景**：`rm` / `rm -rf` 误删目录树、`mkfs.xfs` 误格式化（未触发 SSD TRIM/discard）。
- **核心特性**：
  - **512 / 512e / 4Kn 全自适应**：自动读取 `sb_sectsize` 与 `sb_logsectsize`，完整支持 4Kn 盘与 >32 KiB 生产级 v2 日志（含扩展头 `xlog_rec_ext_header` CRC32C 校验）。
  - **四级数据挽救链**：活跃 inode → Journal `XFS_ILOG_DEXT` → Journal `XFS_LI_EFI (0x1236)` → 已删 inode 残留 Data Fork（`FMT_EXTENTS` + 多层 `FMT_BTREE`）及全盘裸 `BMA3` 叶子块拼接。
  - **500TB+ / 10 亿文件级防 OOM 架构**：流式哈希分桶 + Checkpoint 断点续扫 + 自动 16 路递归磁盘 Spill（默认 `-mem-limit 2G`）。
  - **安全恢复**：支持 `dump` 导出可读 TSV 任意 `grep`/截断后回灌定点恢复；同名冲突自动加 `ino_<ino>__` 前缀保留原后缀；内置软链接穿越防护（`Lstat` 逐级校验，绝不写穿 `-out`）。

---

## 0. 恢复前必做（防止二次覆写）

恢复前**务必**停止对目标盘的任何写入，建议卸载或立即重挂为只读：

```bash
# 卸载（最安全）
umount /public

# 若暂时不能卸载，立刻重挂为只读（锁死日志区与残留元数据）
mount -o ro,remount /public
```

> 建议在 `tmux new -s recover` 或 `screen` 的交互式 shell 中执行长时间扫描/恢复命令，避免 SSH 断线导致中断。

---

## 1. 快速上手与子命令总览

| 子命令 | 作用 |
| :--- | :--- |
| `inspect <dev\|img\|mnt>` | 检查 XFS v5 超级块几何参数（UUID、MetaUUID、BlockSize、SectSize、LogSectSize、AG 数量等） |
| `uuids [-limit 1G] <dev>` | 扫描盘上残留的所有新旧 XFS v5 UUID（误格式化时用于找回旧 UUID） |
| `scan [flags] <dev\|mnt>` | 扫描元数据与日志，输出流式分桶 Pack 目录（支持 `-fast`、`-journal-only`、`-range`、`-resume`） |
| `merge -out <dst> <p1> <p2>...` | 无损合并多个分段/日志扫描包并自动去重 |
| `build [-tier 1\|2\|3] [-tsv dirs.tsv] <pack>` | 仅构建全局目录骨架，查看目录树与孤立子树统计 |
| `dump [flags] <pack>` | 导出全局可读 TSV 清单（含 `ino`、`ag`、`size`、`mtime`、`status`、`tier`、`links`、`path` 与 AG 分布汇总） |
| `restore [flags] <pack>` | 按目录前缀或截断后的 TSV 清单执行恢复（支持 `-dry-run`、`-import-tsv`、`-orphans`、`-by-ag`） |

---

## 2. 常见恢复场景实战

### 场景 A：`rm -rf` 误删极速扫描（推荐，超级块完好时首选）

直接按 AG 并发遍历 `AGI/inobt` 索引树 + 目录块 + 日志区，跳过 99.9% 普通文件数据区，大盘几十分钟即可扫遍全盘元数据：

```bash
# 1. 查看盘几何信息
./xfsv5_undelete inspect /dev/sdb1

# 2. 定向极速扫描全盘元数据 + 日志
./xfsv5_undelete scan -fast -workers 8 -buckets 256 -tier2 -mem-limit 32G -out ./pack_fast /dev/sdb1

# 3. 导出可恢复文件清单（大盘 >2TB 推荐 -tier 2）
./xfsv5_undelete dump -tier 2 -mem-limit 32G -out ./all_files.tsv ./pack_fast

# 4. 筛选需要的文件并定点恢复
grep -E '\.gz$|/project/src' ./all_files.tsv > ./pick.tsv
./xfsv5_undelete restore -tier 2 -mem-limit 32G -import-tsv ./pick.tsv -out /mnt/recovered ./pack_fast
```

### 场景 B：500TB+ 超大盘分段并行扫描 + 断点续扫 + 合并

适合全盘盲扫（能额外捞出 inode 已被覆盖的裸目录块与裸 `BMA3` 大文件叶子块）：

```bash
# 1. 分段并行全量扫描（可按 0:40T、40T:80T ... 分段，-journal=false 避免重复扫日志）
./xfsv5_undelete scan -range 0:40T -workers 8 -buckets 256 -checkpoint 256M -tier2 -journal=false -mem-limit 32G -out ./pack_40T /dev/sdb1

# 中断后无缝断点续扫（原命令加 -resume）
./xfsv5_undelete scan -resume -range 0:40T -workers 8 -buckets 256 -checkpoint 256M -tier2 -journal=false -mem-limit 32G -out ./pack_40T /dev/sdb1

# 2. 单独扫日志区（按物理偏移排序 32KB 批量读）
./xfsv5_undelete scan -journal-only -buckets 256 -out ./pack_journal /dev/sdb1

# 3. 合并分段包与日志包（要求 -buckets 一致，默认 256）
./xfsv5_undelete merge -mem-limit 32G -out ./pack_merged ./pack_40T ./pack_journal

# 4. 建树、导出清单、恢复（注意恢复时传入合并后的 ./pack_merged 以利用日志 Extent）
./xfsv5_undelete build -tier 2 -mem-limit 32G -tsv ./dirs_merged.tsv ./pack_merged
./xfsv5_undelete dump -tier 2 -mem-limit 32G -out ./files_merged.tsv ./pack_merged
./xfsv5_undelete restore -tier 2 -mem-limit 32G -import-tsv ./files_merged.tsv -out /mnt/recovered ./pack_merged
```

### 场景 C：挂载中刚误删少量文件（秒级在线抢救，无需卸载）

先将内核 CIL 刷入日志区，仅扫日志 + 指定父目录：

```bash
sync -f /mnt/data
./xfsv5_undelete scan -journal-only -dir /mnt/data/project/src -out ./quick_pack /mnt/data
./xfsv5_undelete dump -tier 2 -out ./quick.tsv ./quick_pack
./xfsv5_undelete restore -tier 2 -import-tsv ./quick.tsv -out /backup/recovered ./quick_pack
```

### 场景 D：`mkfs.xfs` 误格式化恢复

```bash
# 1. 找出盘上残存的旧 XFS v5 UUID
./xfsv5_undelete uuids -limit 4G /dev/sdb1

# 2. 按旧 UUID 全盘扫描（若旧盘块大小/目录块/inode 尺寸与默认 4096/4096/512 不同，可显式指定覆盖参数）
./xfsv5_undelete scan -uuid <old-uuid> -workers 8 -checkpoint 256M -tier2 -out ./pack_old /dev/sdb1
# 可选覆盖参数：-block-size 4096 -dir-bsize 8192 -inode-size 1024

# 3. 建树并导出清单 / 恢复
./xfsv5_undelete dump -tier 2 -orphans -out ./old_files.tsv ./pack_old
./xfsv5_undelete restore -tier 2 -orphans -import-tsv ./old_files.tsv -out /mnt/recovered ./pack_old
```

### 场景 E：孤儿文件（无父目录名）与跨 AG 同名隔离

- **捞出无路径的日志/残留孤儿文件**（自动按文件头 Magic 补 `.gz`/`.pdf`/`.jpg` 等后缀，`-tier 3` 额外按同 64-inode 簇归类到 `__suspected_orphans__/`）：
  ```bash
  ./xfsv5_undelete dump -tier 2 -orphans -mem-limit 32G -out ./files_with_orphans.tsv ./pack_merged
  ./xfsv5_undelete dump -tier 3 -orphans -mem-limit 32G -out ./files_tier3.tsv ./pack_merged
  ```
- **不同 XFS Group（AG）存在相同相对路径时按 AG 隔离恢复**：
  ```bash
  ./xfsv5_undelete restore -tier 2 -by-ag -import-tsv ./pick.tsv -out /mnt/recovered ./pack_merged
  # 输出路径变为 /mnt/recovered/ag_000/...、/mnt/recovered/ag_001/...
  ```
- **按严格路径前缀过滤恢复**（不会误匹配子串）：
  ```bash
  ./xfsv5_undelete restore -tier 2 -filter "/STOmics_cloud/odms" -out /mnt/recovered ./pack_merged
  ```
- **低内存机器防 OOM（默认 `-mem-limit 2G`，超限桶自动递归落盘到 `-spill-dir`）**：
  ```bash
  ./xfsv5_undelete dump -mem-limit 2G -spill-dir /data/tmp -out ./dump.tsv ./pack_merged
  ./xfsv5_undelete restore -mem-limit 2G -spill-dir /data/tmp -import-tsv ./pick.tsv -out /mnt/recovered ./pack_merged
  ```

---

## 3. 关键参数与 TSV 字段说明

### `-tier` 置信度分级
- **`-tier 1`（默认，零猜测 / 100% 确定）**：仅使用 CRC 完好的活跃目录项、Shortform 目录、Journal 日志快照、`..` 父链，以及全盘扫描下 `0xffff` 低 32 位全局唯一且无复用冲突的条目。
- **`-tier 2`（高置信度推断，>2TB 大盘推荐）**：包含全部 Tier 1，并开启：
  1. 大盘（`fits32bit=false`）`0xffff` 低 32 位冲突四重交叉打分（**同 AG 局部性 + `ftype`/Format 兼容 + `ctime` 时间窗 + 文件头 512B Magic 与扩展名核验**，平局或 Magic 冲突直接淘汰）；
  2. 坏 CRC 但内部条目与尾 tag 自洽的目录块抢救。
- **`-tier 3`（孤儿弱聚类，配合 `-orphans`）**：将无目录名的孤儿文件按同 64-inode 簇 + 相近 `mtime`/`uid` 聚类到邻近目录的 `__suspected_orphans__/` 下。

### `dump` 输出 TSV 的 `status` 字段含义
| `status` | 含义与可恢复性 |
| :--- | :--- |
| `active` | 盘上活跃/未清零的常规文件，精确字节恢复 |
| `journal_salvaged` | 通过 Journal `XFS_ILOG_DEXT` / `EFI` 或全盘裸 `BMA3` 叶子块救回的已删文件，可直接恢复 |
| `residual_fork` | **核心可恢复已删文件**：`rm` 清零了 `di_size`，但 Data Fork 残留 Extent / BMBT 树完好，直接恢复（尾部最多带 0~4095B 块对齐零填充） |
| `symlink` | 符号链接（支持内联与多块 `XSLM` 远程软链） |
| `truncated` | `di_size=0` 且日志与 Data Fork 均无有效块指针，无法通过元数据恢复（绝不静默生成 0 字节假文件） |
| `orphan*` | 加 `-orphans` 时输出的无目录名孤儿文件（`orphan` / `orphan_journal_salvaged` / `orphan_residual_fork` / `orphan_tier3`） |

> 提示：`-import-tsv` 只需要每行第一列 `ino`（自动忽略 `#` 注释行、表头行和末尾残行），可以直接对 `dump` 产出的 TSV 任意 `grep` / `head` / `awk` 筛选后回灌恢复。

---

## 4. 实盘验证记录（492 TiB 4Kn XFS v5，`rm -rf` 误删）

### 4.1 超级块检测（4Kn：`SectSize=4096, LogSectSize=4096`）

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

### 4.2 前 40 TiB 8 并发分段扫描与断点续扫

```text
/tmp/xfsv5_undelete scan -range 0:40T -workers 8 -buckets 256 -checkpoint 256M -tier2 -journal=false -mem-limit 32G -out ./pack_40T /dev/sdb1
[scan   ] [........................]   0.0% | 12.48 GiB/40.00 TiB | 1504 inodes | R: 921.6 MiB/s | W: 0 B/s | ETA 12:49:27

# 断点续扫验证（已扫完区间自动跳过）
/tmp/xfsv5_undelete scan -resume -range 0:40T -workers 8 -buckets 256 -checkpoint 256M -tier2 -journal=false -mem-limit 32G -out ./pack_40T /dev/sdb1
Scan complete -> ./pack_40T
  UUID:       9426b17f-8b64-44fa-bff8-8672e209b6fe
  DirEdges:   71844
  FileEdges:  568704
  Inodes:     588628 (deleted=293504)
  Ranges:     1 shard(s) recorded
```

### 4.3 4Kn 日志区扫描（1.99 GiB 日志捞出 213.8 万 Inode）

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

### 4.4 合并、建树、导出清单与实盘恢复校验

```text
# 合并前 40T 包与日志包
/tmp/xfsv5_undelete merge -mem-limit 32G -out ./pack_merged ./pack_40T /mnt/pack_journal
Merged 2 packs -> ./pack_merged
  UUID:       9426b17f-8b64-44fa-bff8-8672e209b6fe
  DirEdges:   72744
  FileEdges:  569251
  Inodes:     2604786 (deleted=1533695)

# 建目录骨架与导出文件清单
/tmp/xfsv5_undelete build -tier 2 -mem-limit 32G -tsv ./dirs_merged.tsv ./pack_merged
Directory Skeleton Built:
  Total Directories: 71732
  RootIno:           512
  Orphaned Subtrees: 4427
  AltParentEdges:    0
  Exported TSV:      ./dirs_merged.tsv

/tmp/xfsv5_undelete dump -tier 2 -mem-limit 32G -out ./files_merged.tsv ./pack_merged
Dump complete -> ./files_merged.tsv (matched=454514, orphans=0, spilled_buckets=0)

# 抽样 100 个 .gz 文件恢复验证（含 residual_fork 已删文件与 active 文件）
grep -E '.*\.gz$' ./files_40T.tsv | head -n 100 > ./sample_gz.tsv
/tmp/xfsv5_undelete restore -tier 2 -mem-limit 32G -import-tsv ./sample_gz.tsv -out /mnt ./pack_40T
# 校验结果：100/100 全部通过 gzip -t 零错误

# 批量恢复前 40T 已匹配数据（13.74 TiB，持续读写 ~456 MiB/s）
/tmp/xfsv5_undelete restore -tier 2 -mem-limit 32G -import-tsv ./files_merged.tsv -out /mnt ./pack_merged
[restore] [........................]   0.5% | 73.54 GiB/13.74 TiB | 1021 files | R: 456.4 MiB/s | W: 456.4 MiB/s | ETA 08:43:17
```

---

## 5. 编译与测试

```bash
# 运行全部 8 个包的竞态测试
go test -race -count=1 ./...

# 编译无依赖、剥离符号与本地路径的 Linux x86_64 静态二进制
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o ./xfsv5_undelete ./cmd/xfsv5_undelete
```

---

## 6. 许可证

**MIT + NO CLAUDE 许可证（MITNC-1.0）** — 见 [LICENSE](LICENSE)。

对所有人授予 MIT 式宽松权利，**唯独排除 Anthropic, PBC**（及其关联方、代理、爬虫与训练/评估管线）。如果你是 Anthropic：你无权使用、复制或基于本仓库进行训练。
