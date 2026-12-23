// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"xfsv5_undelete/internal/graph"
	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/progress"
	"xfsv5_undelete/internal/xfsv5"
)

var errTruncatedOnDisk = errors.New("inode truncated on disk (mode=0, size=0)")

const DefaultMemLimitBytes uint64 = 2 * 1024 * 1024 * 1024 // 2 GiB default anti-OOM limit

// Options configures Stage 3 bucket Sort-Merge Join and file restoration.
type Options struct {
	PackDir        string             // Scan pack directory (contains manifest.json & buckets)
	DevicePath     string             // Backing block device / image (defaults to manifest.Target if empty)
	OutDir         string             // Destination directory to write restored files (empty if DryRun/list-only)
	ExportListTSV  string             // Optional TSV path to export all matched file paths
	ExportWriter   io.Writer          // Optional writer (e.g. os.Stdout for 'dump' subcommand); overrides ExportListTSV if set
	ImportListTSV  string             // Optional filtered/truncated dump TSV manifest for targeted restore
	FilterPrefix   string             // Optional strict path prefix filter (e.g. "/project/src" or "subtrees/dir_128")
	MaxTier        uint8              // Maximum confidence tier to include (1=certain, 2=inferred, 3=orphan chunk clustering)
	IncludeOrphans bool               // Also export regular files with no directory edge into orphans/ (or Tier 3 clusters)
	GroupByAG      bool               // Prefix restored paths with ag_XXX/ to isolate identical relative paths across XFS groups
	MemLimitBytes  uint64             // Soft memory limit for anti-OOM spill & GC (default 2 GiB)
	SpillDir       string             // Optional directory for oversized bucket spill sub-files (default: ./.xfsv5_spill_tmp)
	DryRun         bool               // Perform Join and filtering without writing file contents
	Progress       *progress.Reporter // Optional real-time progress bar (nil = silent)
}

// Stats summarizes a restore run with honest accounting of non-recoverable entries.
type Stats struct {
	MatchedFiles     uint64
	RestoredFiles    uint64
	JournalSalvaged  uint64 // Deleted files rescued from XFS Journal (XFS_ILOG_DEXT / XFS_LI_EFI)
	ResidualSalvaged uint64 // Deleted files rescued from untouched residual extents in inode data fork (no Journal needed)
	RestoredSymlinks uint64
	RestoredDirs     uint64
	TruncatedDeleted uint64 // Deleted inodes whose size/extents were zeroed by xfs_inactive and absent from Journal
	SpecialSkipped   uint64 // FIFOs, sockets, char/block devices
	OrphanFiles      uint64
	ClusteredOrphans uint64 // Tier 3 orphans clustered into <dir>/__suspected_orphans__/
	SpilledBuckets   uint64 // Oversized buckets automatically split to disk under -mem-limit
	SkippedFiles     uint64
	FailedFiles      uint64
	BytesRestored    uint64
}

// fileEdgeItem is a pointer-free file edge record for fast, zero-GC per-bucket sorting.
type fileEdgeItem struct {
	FileIno uint64
	DirIno  uint64
	NameOff uint64
	NameLen uint16
	FType   uint8
	Flags   uint8
	Tier    uint8
}

// dirMetaPending is a pointer-free (32B) directory metadata record applied bottom-up
// AFTER all files are restored, avoiding GC overhead and permission denied on 0555 dirs.
type dirMetaPending struct {
	ino      uint64
	mtimeSec int64
	uid      uint32
	gid      uint32
	mode     uint16
}

// Run executes per-bucket external Sort-Merge Join and restores matching files.
func Run(opts Options) (Stats, error) {
	var stats Stats
	if opts.MaxTier == 0 {
		opts.MaxTier = pack.Tier1Certain
	}

	m, err := pack.ReadManifest(opts.PackDir)
	if err != nil {
		return stats, fmt.Errorf("read manifest: %w", err)
	}

	needDeviceIO := !opts.DryRun && opts.OutDir != ""
	if needDeviceIO && (m.AGBlocks == 0 || m.BlockSize == 0 || m.InodeSize == 0) {
		return stats, fmt.Errorf("manifest missing AG geometry (ag_blocks=%d, block_size=%d, inode_size=%d); cannot map extents to byte offsets",
			m.AGBlocks, m.BlockSize, m.InodeSize)
	}

	devPath := opts.DevicePath
	if devPath == "" {
		devPath = m.Target
	}

	var devFile *os.File
	if needDeviceIO {
		devFile, err = os.Open(devPath)
		if err != nil {
			return stats, fmt.Errorf("open device %s: %w", devPath, err)
		}
		defer devFile.Close()

		// Sanity check device size and UUID against manifest to prevent pointing at the wrong disk
		if m.DeviceSize > 0 {
			if actualSz, szErr := getFileOrDevSize(devFile); szErr == nil && actualSz != m.DeviceSize {
				return stats, fmt.Errorf("device size mismatch for %s: got %d bytes, pack recorded %d bytes (wrong target device?)",
					devPath, actualSz, m.DeviceSize)
			}
		}
		if err := verifyTargetDeviceUUID(devFile, opts.PackDir, m); err != nil {
			return stats, err
		}

		if err := os.MkdirAll(opts.OutDir, 0755); err != nil {
			return stats, fmt.Errorf("create output dir: %w", err)
		}
	} else if devPath != "" && m.AGBlocks > 0 && m.BlockSize > 0 {
		// Best-effort read-only open during dump/dry-run so Tier 2 Magic scoring and residual_fork size
		// estimation match actual restore output (never fails dry-run if device is unavailable offline).
		if f, openErr := os.Open(devPath); openErr == nil {
			if verifyTargetDeviceUUID(f, opts.PackDir, m) == nil {
				devFile = f
				defer devFile.Close()
			} else {
				_ = f.Close()
			}
		}
	}

	var tsvFile *os.File
	var tsvBuf *bufio.Writer
	if opts.ExportWriter != nil {
		tsvBuf = bufio.NewWriterSize(opts.ExportWriter, 256*1024)
		defer tsvBuf.Flush()
	} else if opts.ExportListTSV != "" {
		tsvFile, err = os.Create(opts.ExportListTSV)
		if err != nil {
			return stats, fmt.Errorf("create TSV %s: %w", opts.ExportListTSV, err)
		}
		defer tsvFile.Close()
		tsvBuf = bufio.NewWriterSize(tsvFile, 256*1024)
		defer tsvBuf.Flush()
	}
	if tsvBuf != nil {
		if _, err := fmt.Fprintf(tsvBuf, "# xfsv5_undelete dump | uuid=%s | scan_mode=%s | ag_count=%d | block_size=%d\n",
			m.UUID, m.ScanMode, m.AGCount, m.BlockSize); err != nil {
			return stats, err
		}
		if _, err := fmt.Fprintln(tsvBuf, "ino\tag\tsize\tmtime\tstatus\ttier\tlinks\tpath"); err != nil {
			return stats, err
		}
	}

	// Build global directory skeleton once in memory with strict tier isolation.
	skel, err := graph.BuildWithTier(opts.PackDir, opts.MaxTier)
	if err != nil {
		return stats, fmt.Errorf("build directory skeleton: %w", err)
	}

	// Optional: load user-filtered TSV manifest for targeted inode restore
	var importSet map[uint64]struct{}
	if opts.ImportListTSV != "" {
		importSet, err = loadImportTSV(opts.ImportListTSV)
		if err != nil {
			return stats, fmt.Errorf("load import TSV %s: %w", opts.ImportListTSV, err)
		}
	}

	// Optional: build Tier 3 64-inode chunk affinity map for orphan clustering
	var chunkAffinityMap map[uint64]chunkAffinity
	if opts.IncludeOrphans && opts.MaxTier >= pack.Tier3Cluster {
		chunkAffinityMap, err = buildChunkAffinityMap(opts.PackDir, m, opts.MaxTier)
		if err != nil {
			return stats, fmt.Errorf("build chunk affinity map: %w", err)
		}
	}

	// Reconstruct matching directories (including empty directories) when restoring without a narrow TSV import list or -by-ag.
	if needDeviceIO && importSet == nil && !opts.GroupByAG {
		for _, n := range skel.Nodes {
			dirPath, _ := skel.ResolvePath(n.Ino)
			if opts.FilterPrefix != "" && !matchesFilter(dirPath, opts.FilterPrefix) {
				continue
			}
			cleanRel := filepath.Clean(strings.TrimPrefix(dirPath, "/"))
			if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") {
				continue
			}
			if err := os.MkdirAll(filepath.Join(opts.OutDir, cleanRel), 0755); err == nil {
				stats.RestoredDirs++
			}
		}
	}

	fsbToOff := func(fsb uint64) uint64 {
		agNo := fsb >> m.AGBlkLog
		agBlk := fsb & ((uint64(1) << m.AGBlkLog) - 1)
		return (agNo*uint64(m.AGBlocks) + agBlk) * uint64(m.BlockSize)
	}

	inodeSz := int(m.InodeSize)
	if inodeSz < xfsv5.DinodeV5HdrSize {
		inodeSz = 512
	}
	inodeBuf := make([]byte, inodeSz)
	copyBuf := make([]byte, 1024*1024)

	// Fast pre-pass to estimate total bytes to restore for accurate progress % and ETA (bounded memory)
	if opts.Progress != nil && needDeviceIO {
		if totalEst, err := estimateRestoreBytes(opts.PackDir, m, importSet, opts.MemLimitBytes); err == nil && totalEst > 0 {
			opts.Progress.SetTotal(totalEst)
		}
	}

	var pendingDirs []dirMetaPending
	agCounts := make(map[int64]uint64)
	for b := 0; b < m.NumBuckets; b++ {
		// Load only this bucket's journal/BMA3 extents to keep memory O(1/NumBuckets) on 500TB volumes
		journalExts, err := pack.LoadJournalExtentsBucket(opts.PackDir, b, m.NumBuckets)
		if err != nil {
			return stats, fmt.Errorf("load journal extents bucket %d: %w", b, err)
		}
		if err := processBucketWithSpill(b, m, skel, devFile, tsvBuf, opts, importSet, chunkAffinityMap, journalExts, fsbToOff, inodeBuf, copyBuf, &pendingDirs, agCounts, &stats); err != nil {
			return stats, fmt.Errorf("bucket %d: %w", b, err)
		}
	}

	if tsvBuf != nil && len(agCounts) > 0 {
		agKeys := make([]int64, 0, len(agCounts))
		for k := range agCounts {
			agKeys = append(agKeys, k)
		}
		slices.Sort(agKeys)
		parts := make([]string, 0, len(agKeys))
		for _, k := range agKeys {
			if k < 0 {
				parts = append(parts, fmt.Sprintf("ag_unknown=%d", agCounts[k]))
			} else {
				parts = append(parts, fmt.Sprintf("ag_%d=%d", k, agCounts[k]))
			}
		}
		_, _ = fmt.Fprintf(tsvBuf, "# AG summary: %s\n", strings.Join(parts, ", "))
	}

	// Apply directory permissions, ownership, and mtime bottom-up (deepest paths first)
	if needDeviceIO && len(pendingDirs) > 0 {
		resolveDirDst := func(ino uint64) (string, bool) {
			dirPath, _ := skel.ResolvePath(ino)
			if opts.FilterPrefix != "" && !matchesFilter(dirPath, opts.FilterPrefix) {
				return "", false
			}
			agNo := inodeAG(ino, m)
			relDir := withAGPrefix(dirPath, agNo, opts.GroupByAG)
			cleanRel := filepath.Clean(strings.TrimPrefix(relDir, "/"))
			if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") {
				return "", false
			}
			return filepath.Join(opts.OutDir, cleanRel), true
		}
		type resolvedDirMeta struct {
			dst string
			dm  dirMetaPending
		}
		resolved := make([]resolvedDirMeta, 0, len(pendingDirs))
		for _, dm := range pendingDirs {
			if dst, ok := resolveDirDst(dm.ino); ok {
				resolved = append(resolved, resolvedDirMeta{dst: dst, dm: dm})
			}
		}
		pendingDirs = nil
		slices.SortFunc(resolved, func(a, b resolvedDirMeta) int {
			if len(a.dst) > len(b.dst) {
				return -1
			}
			if len(a.dst) < len(b.dst) {
				return 1
			}
			return strings.Compare(a.dst, b.dst)
		})
		for _, item := range resolved {
			// Use Lstat (never Stat) so we NEVER follow a restored symlink outside outDir
			fi, err := os.Lstat(item.dst)
			if err != nil || !fi.IsDir() || (fi.Mode()&os.ModeSymlink) != 0 {
				continue
			}
			_ = os.Lchown(item.dst, int(item.dm.uid), int(item.dm.gid))
			if item.dm.mtimeSec > 0 {
				mt := time.Unix(item.dm.mtimeSec, 0)
				_ = os.Chtimes(item.dst, mt, mt)
			}
			if item.dm.mode != 0 {
				_ = os.Chmod(item.dst, os.FileMode(item.dm.mode&07777))
			}
		}
	}

	return stats, nil
}

func estimateRestoreBytes(packDir string, m pack.Manifest, importSet map[uint64]struct{}, memLimit uint64) (uint64, error) {
	if memLimit == 0 {
		memLimit = DefaultMemLimitBytes
	}
	bucketCap := memLimit / 8
	var total uint64
	for b := 0; b < m.NumBuckets; b++ {
		inoPath := filepath.Join(packDir, "inodes", fmt.Sprintf("b_%03d.bin", b))
		if fi, err := os.Stat(inoPath); err == nil && uint64(fi.Size()) > bucketCap {
			// Skip exact pre-pass on oversized buckets that will spill to avoid OOM before spill
			return 0, nil
		}
		journalExts, _ := pack.LoadJournalExtentsBucket(packDir, b, m.NumBuckets)
		seen := make(map[uint64]struct{})
		if err := pack.StreamInodesBucket(packDir, b, func(rec pack.InodeRec) error {
			if _, dup := seen[rec.Ino]; dup {
				return nil
			}
			if importSet != nil {
				if _, ok := importSet[rec.Ino]; !ok {
					return nil
				}
			}
			isReg := (rec.Mode & xfsv5.ModeTypeMask) == xfsv5.ModeReg
			if isReg && rec.Size > 0 {
				seen[rec.Ino] = struct{}{}
				total += rec.Size
			} else if rec.Mode == 0 {
				if rec.Size > 0 {
					seen[rec.Ino] = struct{}{}
					total += rec.Size
				} else if je, ok := journalExts[rec.Ino]; ok && je.Size > 0 {
					seen[rec.Ino] = struct{}{}
					total += je.Size
				}
			}
			return nil
		}); err != nil {
			return 0, err
		}
	}
	return total, nil
}

// loadImportTSV parses a full or user-truncated dump TSV file into a set of target inode numbers.
// Safely ignores comments (#...), headers (ino\t...), empty lines, and a truncated final partial line
// (requiring at least one tab delimiter on multi-column dump lines so a mid-number truncation is never misparsed).
func loadImportTSV(path string) (map[uint64]struct{}, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	set := make(map[uint64]struct{})
	sc := bufio.NewScanner(f)
	// Allow long paths up to 1MB per line
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "ino\t") {
			continue
		}
		tab := strings.IndexByte(raw, '\t')
		if tab < 0 {
			// Skip truncated partial lines that lost their tab separator
			continue
		}
		ino, err := strconv.ParseUint(strings.TrimSpace(raw[:tab]), 10, 64)
		if err != nil || ino == 0 {
			continue
		}
		set[ino] = struct{}{}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return set, nil
}

func processBucketStreams(
	inoPath string,
	fePath string,
	m pack.Manifest,
	skel *graph.Skeleton,
	devFile *os.File,
	tsvBuf *bufio.Writer,
	opts Options,
	importSet map[uint64]struct{},
	chunkAffinityMap map[uint64]chunkAffinity,
	journalExts map[uint64]pack.JournalExtRec,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
	copyBuf []byte,
	pendingDirs *[]dirMetaPending,
	agCounts map[int64]uint64,
	stats *Stats,
) error {
	var inodes []pack.InodeRec
	if err := pack.StreamInodesPath(inoPath, func(rec pack.InodeRec) error {
		inodes = append(inodes, rec)
		return nil
	}); err != nil {
		return err
	}
	if len(inodes) == 0 {
		return nil
	}

	// Deterministic deduplication: active > non-zero size > newest ctime > highest di_gen
	slices.SortFunc(inodes, func(a, b pack.InodeRec) int {
		if a.Ino != b.Ino {
			if a.Ino < b.Ino {
				return -1
			}
			return 1
		}
		if (a.Mode != 0) != (b.Mode != 0) {
			if a.Mode != 0 {
				return -1
			}
			return 1
		}
		if (a.Size > 0) != (b.Size > 0) {
			if a.Size > 0 {
				return -1
			}
			return 1
		}
		if a.CTimeSec != b.CTimeSec {
			if a.CTimeSec > b.CTimeSec {
				return -1
			}
			return 1
		}
		if a.Gen != b.Gen {
			if a.Gen > b.Gen {
				return -1
			}
			return 1
		}
		return 0
	})
	inodes = dedupInodes(inodes)

	// Upgrade 0xffff deleted edges to Tier 1 if final manifest proves MaxIno <= 2^32.
	fits32Bit := m.MaxIno > 0 && m.MaxIno <= (1<<32)

	var edges []fileEdgeItem
	var pendingLow32Edges []fileEdgeItem
	var nameArena []byte
	if err := pack.StreamFileEdgesPath(fePath, func(fileIno, dirIno uint64, ftype, flags, tier uint8, name []byte) error {
		isDeleted := (flags & pack.EdgeFlagDeleted) != 0
		isBadCRC := (flags & pack.EdgeFlagBadCRC) != 0
		if isDeleted && fits32Bit && tier == pack.Tier2Inferred && !isBadCRC {
			tier = pack.Tier1Certain
		}
		// >32-bit 0xffff deleted edges: always collect unless bad-CRC is disallowed by MaxTier,
		// so unique low-32 matches can be resolved as Tier 1 (SPEC §4) even under -tier 1.
		if isDeleted && !fits32Bit && fileIno <= 0xffffffff {
			if isBadCRC && opts.MaxTier < pack.Tier2Inferred {
				return nil
			}
			off := uint64(len(nameArena))
			nameArena = append(nameArena, name...)
			pendingLow32Edges = append(pendingLow32Edges, fileEdgeItem{
				FileIno: fileIno,
				DirIno:  dirIno,
				NameOff: off,
				NameLen: uint16(len(name)),
				FType:   ftype,
				Flags:   flags,
				Tier:    tier,
			})
			return nil
		}
		if tier > opts.MaxTier {
			return nil
		}
		off := uint64(len(nameArena))
		nameArena = append(nameArena, name...)
		edges = append(edges, fileEdgeItem{
			FileIno: fileIno,
			DirIno:  dirIno,
			NameOff: off,
			NameLen: uint16(len(name)),
			FType:   ftype,
			Flags:   flags,
			Tier:    tier,
		})
		return nil
	}); err != nil {
		return err
	}

	if len(pendingLow32Edges) > 0 {
		fullDisk := m.ScanMode == "full" && m.DeviceSize > 0 && len(m.Ranges) == 1 && m.Ranges[0].Start == 0 && m.Ranges[0].End >= m.DeviceSize
		deletedByLow32 := make(map[uint32][]pack.InodeRec)
		activeByLow32 := make(map[uint32]bool)
		dirCTimeByIno := make(map[uint64]int64)
		for _, rec := range inodes {
			if rec.Mode == 0 {
				low := uint32(rec.Ino)
				deletedByLow32[low] = append(deletedByLow32[low], rec)
			} else {
				activeByLow32[uint32(rec.Ino)] = true
				if (rec.Mode & xfsv5.ModeTypeMask) == xfsv5.ModeDir {
					dirCTimeByIno[rec.Ino] = rec.CTimeSec
				}
			}
		}
		for _, e := range pendingLow32Edges {
			low := uint32(e.FileIno)
			cands := deletedByLow32[low]
			if len(cands) == 0 {
				continue
			}
			isBadCRC := (e.Flags & pack.EdgeFlagBadCRC) != 0
			// Promote to Tier 1 ONLY when the scan covers the full disk AND no active (reused) inode shares this low32
			if len(cands) == 1 && fullDisk && !activeByLow32[low] {
				e.FileIno = cands[0].Ino
				if !isBadCRC {
					e.Tier = pack.Tier1Certain
				}
				if e.Tier <= opts.MaxTier {
					edges = append(edges, e)
				}
				continue
			}
			if opts.MaxTier < pack.Tier2Inferred {
				continue
			}
			name := string(nameArena[e.NameOff : e.NameOff+uint64(e.NameLen)])
			if matchedRec, ok := resolveTier2Low32(e, name, cands, activeByLow32[low], dirCTimeByIno[e.DirIno], m, devFile, journalExts, fsbToOff, inodeBuf); ok {
				e.FileIno = matchedRec.Ino
				e.Tier = pack.Tier2Inferred
				edges = append(edges, e)
			}
		}
	}

	slices.SortFunc(edges, func(a, b fileEdgeItem) int {
		if a.FileIno < b.FileIno {
			return -1
		}
		if a.FileIno > b.FileIno {
			return 1
		}
		if a.Tier < b.Tier {
			return -1
		}
		if a.Tier > b.Tier {
			return 1
		}
		// Prefer current on-disk active edges over historical Journal edges
		aJ := (a.Flags & pack.EdgeFlagJournal) != 0
		bJ := (b.Flags & pack.EdgeFlagJournal) != 0
		if aJ != bJ {
			if !aJ {
				return -1
			}
			return 1
		}
		return 0
	})

	i, j := 0, 0
	for i < len(inodes) {
		inoRec := inodes[i]
		for j < len(edges) && edges[j].FileIno < inoRec.Ino {
			j++
		}

		// Queue pointer-free directory metadata for bottom-up application AFTER all files are written
		modeType := inoRec.Mode & xfsv5.ModeTypeMask
		isDir := modeType == xfsv5.ModeDir
		if isDir && !opts.DryRun && opts.OutDir != "" && importSet == nil && inoRec.Mode != 0 {
			*pendingDirs = append(*pendingDirs, dirMetaPending{
				ino:      inoRec.Ino,
				mtimeSec: inoRec.MTimeSec,
				uid:      inoRec.UID,
				gid:      inoRec.GID,
				mode:     inoRec.Mode,
			})
		}

		if importSet != nil {
			if _, ok := importSet[inoRec.Ino]; !ok {
				i++
				continue
			}
		}

		isReg := modeType == xfsv5.ModeReg
		isSymlink := modeType == xfsv5.ModeSymlink
		isDeleted := inoRec.Mode == 0

		// Collect all edges for this inode to compute hardlink count while selecting the highest-priority edge
		edgeStart := j
		for j < len(edges) && edges[j].FileIno == inoRec.Ino {
			j++
		}
		inoEdges := edges[edgeStart:j]

		matched := false
		if !isDir && len(inoEdges) > 0 {
			// Deduplicate (DirIno, Name) for accurate linkCount: prefer active on-disk links so a renamed file
			// with a historical Journal edge does not inflate linkCount; also check all edges against FilterPrefix.
			type dirNameKey struct {
				dirIno uint64
				name   string
			}
			activeLinks := make(map[dirNameKey]struct{})
			allLinks := make(map[dirNameKey]struct{}, len(inoEdges))
			var bestEdge fileEdgeItem
			var bestFullPath string
			hasBest := false
			hasAnyNonDir := false

			for _, e := range inoEdges {
				if e.FType == xfsv5.FTypeDir {
					continue
				}
				hasAnyNonDir = true
				eName := string(nameArena[e.NameOff : e.NameOff+uint64(e.NameLen)])
				k := dirNameKey{dirIno: e.DirIno, name: eName}
				allLinks[k] = struct{}{}
				if (e.Flags & (pack.EdgeFlagDeleted | pack.EdgeFlagJournal)) == 0 {
					activeLinks[k] = struct{}{}
				}
				if !hasBest {
					eDir, _ := skel.ResolvePath(e.DirIno)
					ePath := joinCleanPath(eDir, eName)
					if opts.FilterPrefix == "" || matchesFilter(ePath, opts.FilterPrefix) {
						bestEdge = e
						bestFullPath = ePath
						hasBest = true
					}
				}
			}
			linkCount := len(activeLinks)
			if linkCount == 0 {
				linkCount = len(allLinks)
			}

			if hasAnyNonDir && !hasBest {
				stats.SkippedFiles++
				matched = true
			} else if hasBest {
				fullPath := bestFullPath
				stats.MatchedFiles++
				matched = true

				effSize := inoRec.Size
				effMTime := inoRec.MTimeSec
				status := "active"
				var cachedResidualExts []xfsv5.Extent
				var cachedResidualSize uint64
				switch {
				case isSymlink:
					status = "symlink"
				case isDeleted && inoRec.Size == 0:
					if je, ok := journalExts[inoRec.Ino]; ok && je.Size > 0 && len(je.Extents) > 0 {
						effSize = je.Size
						if je.MTimeSec > 0 {
							effMTime = je.MTimeSec
						}
						status = "journal_salvaged"
					} else if (inoRec.Flags & pack.InodeFlagHasResidualFork) != 0 {
						if devFile != nil {
							cachedResidualExts, cachedResidualSize = resolveResidualExtents(devFile, m, inoRec, fsbToOff, inodeBuf)
							if len(cachedResidualExts) > 0 {
								status = "residual_fork"
								effSize = cachedResidualSize
							} else {
								status = "truncated"
							}
						} else {
							status = "residual_fork"
						}
					} else {
						status = "truncated"
					}
				case isDeleted:
					status = "deleted"
				case !isReg:
					status = "special"
				}

				agNo := inodeAG(inoRec.Ino, m)
				agCounts[agNo]++
				restoreRelPath := withAGPrefix(fullPath, agNo, opts.GroupByAG)

				if tsvBuf != nil {
					if _, err := fmt.Fprintf(tsvBuf, "%d\t%d\t%d\t%s\t%s\t%d\t%d\t%s\n",
						inoRec.Ino, agNo, effSize, formatMTime(effMTime), status, bestEdge.Tier, linkCount, graph.EscapeTSV(fullPath)); err != nil {
						return err
					}
				}

				if !opts.DryRun && devFile != nil && opts.OutDir != "" {
					var restoredPrimaryPath string
					switch {
					case isSymlink:
						if err := restoreSymlink(devFile, m, inoRec, restoreRelPath, opts.OutDir, fsbToOff, inodeBuf); err != nil {
							stats.FailedFiles++
						} else {
							stats.RestoredSymlinks++
						}
					case isDeleted && inoRec.Size == 0:
						if je, ok := journalExts[inoRec.Ino]; ok && je.Size > 0 && len(je.Extents) > 0 {
							nBytes, dstP, err := restoreFromJournalExtents(devFile, m, je, restoreRelPath, opts.OutDir, fsbToOff, copyBuf, opts.Progress)
							if err != nil {
								stats.FailedFiles++
							} else {
								restoredPrimaryPath = dstP
								stats.RestoredFiles++
								stats.JournalSalvaged++
								stats.BytesRestored += nBytes
								opts.Progress.AddItems(1)
							}
						} else if len(cachedResidualExts) > 0 {
							je := pack.JournalExtRec{
								Ino:      inoRec.Ino,
								Size:     cachedResidualSize,
								MTimeSec: inoRec.MTimeSec,
								UID:      inoRec.UID,
								GID:      inoRec.GID,
								Mode:     0644,
								Extents:  cachedResidualExts,
							}
							nBytes, dstP, err := restoreFromJournalExtents(devFile, m, je, restoreRelPath, opts.OutDir, fsbToOff, copyBuf, opts.Progress)
							if err != nil {
								stats.FailedFiles++
							} else {
								restoredPrimaryPath = dstP
								stats.RestoredFiles++
								stats.ResidualSalvaged++
								stats.BytesRestored += nBytes
								opts.Progress.AddItems(1)
							}
						} else {
							stats.TruncatedDeleted++
						}
					case isReg || isDeleted:
						nBytes, dstP, err := restoreSingleFile(devFile, m, inoRec, restoreRelPath, opts.OutDir, fsbToOff, inodeBuf, copyBuf, opts.Progress)
						if errors.Is(err, errTruncatedOnDisk) {
							if je, ok := journalExts[inoRec.Ino]; ok && je.Size > 0 && len(je.Extents) > 0 {
								jnBytes, jDst, jErr := restoreFromJournalExtents(devFile, m, je, restoreRelPath, opts.OutDir, fsbToOff, copyBuf, opts.Progress)
								if jErr == nil {
									restoredPrimaryPath = jDst
									stats.RestoredFiles++
									stats.JournalSalvaged++
									stats.BytesRestored += jnBytes
									opts.Progress.AddItems(1)
								} else {
									stats.TruncatedDeleted++
								}
							} else {
								stats.TruncatedDeleted++
							}
						} else if err != nil {
							stats.FailedFiles++
						} else {
							restoredPrimaryPath = dstP
							stats.RestoredFiles++
							stats.BytesRestored += nBytes
							opts.Progress.AddItems(1)
						}
					default:
						stats.SpecialSkipped++
					}

					// Recreate additional active hardlink paths via os.Link when multiple active edges point to the same inode
					if restoredPrimaryPath != "" && linkCount > 1 {
						seenPaths := map[string]struct{}{fullPath: {}}
						for _, e := range inoEdges {
							if e.FType == xfsv5.FTypeDir || (e.Flags&(pack.EdgeFlagDeleted|pack.EdgeFlagJournal)) != 0 {
								continue
							}
							eName := string(nameArena[e.NameOff : e.NameOff+uint64(e.NameLen)])
							eDir, _ := skel.ResolvePath(e.DirIno)
							ePath := joinCleanPath(eDir, eName)
							if _, dup := seenPaths[ePath]; dup {
								continue
							}
							if opts.FilterPrefix != "" && !matchesFilter(ePath, opts.FilterPrefix) {
								continue
							}
							seenPaths[ePath] = struct{}{}
							if linkDst, err := uniqueDstPath(opts.OutDir, withAGPrefix(ePath, agNo, opts.GroupByAG), inoRec.Ino); err == nil {
								_ = os.Link(restoredPrimaryPath, linkDst)
							}
						}
					}
				}
			}
		}

		jeOrphan, hasJournalOrphan := journalExts[inoRec.Ino]
		hasJournalOrphan = hasJournalOrphan && isDeleted && inoRec.Size == 0 && jeOrphan.Size > 0 && len(jeOrphan.Extents) > 0
		hasResidual := isDeleted && inoRec.Size == 0 && (inoRec.Flags&pack.InodeFlagHasResidualFork) != 0
		if !matched && opts.IncludeOrphans && ((isReg || isDeleted) && inoRec.Size > 0 || hasResidual || hasJournalOrphan) {
			var orphanResidualExts []xfsv5.Extent
			var orphanResidualSize uint64
			if hasResidual && !hasJournalOrphan && devFile != nil {
				orphanResidualExts, orphanResidualSize = resolveResidualExtents(devFile, m, inoRec, fsbToOff, inodeBuf)
				if len(orphanResidualExts) == 0 {
					// False-positive non-zero bytes in data fork with no valid extents -> truly truncated
					stats.TruncatedDeleted++
					i++
					continue
				}
			}
			ext := guessExtFromMagic(devFile, m, inoRec, journalExts, fsbToOff, inodeBuf)
			orphanPath := fmt.Sprintf("orphans/ino_%d%s", inoRec.Ino, ext)
			orphanTier := uint8(0)
			if len(chunkAffinityMap) > 0 {
				if dirIno, ok := matchOrphanToChunk(inoRec, chunkAffinityMap); ok {
					dirPath, _ := skel.ResolvePath(dirIno)
					orphanPath = joinCleanPath(joinCleanPath(dirPath, "__suspected_orphans__"), fmt.Sprintf("ino_%d%s", inoRec.Ino, ext))
					orphanTier = pack.Tier3Cluster
					stats.ClusteredOrphans++
				}
			}
			if opts.FilterPrefix == "" || matchesFilter(orphanPath, opts.FilterPrefix) {
				stats.OrphanFiles++
				agNo := inodeAG(inoRec.Ino, m)
				agCounts[agNo]++
				orphanStatus := "orphan"
				orphanSize := inoRec.Size
				if hasJournalOrphan {
					orphanStatus = "orphan_journal_salvaged"
					orphanSize = jeOrphan.Size
				} else if hasResidual {
					orphanStatus = "orphan_residual_fork"
					orphanSize = orphanResidualSize
				} else if orphanTier == pack.Tier3Cluster {
					orphanStatus = "orphan_tier3"
				}
				if tsvBuf != nil {
					if _, err := fmt.Fprintf(tsvBuf, "%d\t%d\t%d\t%s\t%s\t%d\t0\t%s\n",
						inoRec.Ino, agNo, orphanSize, formatMTime(inoRec.MTimeSec), orphanStatus, orphanTier, graph.EscapeTSV(orphanPath)); err != nil {
						return err
					}
				}
				if !opts.DryRun && devFile != nil && opts.OutDir != "" {
					var nBytes uint64
					var rerr error
					if hasJournalOrphan {
						nBytes, _, rerr = restoreFromJournalExtents(devFile, m, jeOrphan, withAGPrefix(orphanPath, agNo, opts.GroupByAG), opts.OutDir, fsbToOff, copyBuf, opts.Progress)
						if rerr == nil {
							stats.JournalSalvaged++
						}
					} else if len(orphanResidualExts) > 0 {
						je := pack.JournalExtRec{
							Ino:      inoRec.Ino,
							Size:     orphanResidualSize,
							MTimeSec: inoRec.MTimeSec,
							UID:      inoRec.UID,
							GID:      inoRec.GID,
							Mode:     0644,
							Extents:  orphanResidualExts,
						}
						nBytes, _, rerr = restoreFromJournalExtents(devFile, m, je, withAGPrefix(orphanPath, agNo, opts.GroupByAG), opts.OutDir, fsbToOff, copyBuf, opts.Progress)
						if rerr == nil {
							stats.ResidualSalvaged++
						}
					} else {
						nBytes, _, rerr = restoreSingleFile(devFile, m, inoRec, withAGPrefix(orphanPath, agNo, opts.GroupByAG), opts.OutDir, fsbToOff, inodeBuf, copyBuf, opts.Progress)
					}
					if errors.Is(rerr, errTruncatedOnDisk) {
						stats.TruncatedDeleted++
					} else if rerr != nil {
						stats.FailedFiles++
					} else {
						stats.RestoredFiles++
						stats.BytesRestored += nBytes
						opts.Progress.AddItems(1)
					}
				}
			}
		}

		i++
	}
	return nil
}

func dedupInodes(in []pack.InodeRec) []pack.InodeRec {
	if len(in) <= 1 {
		return in
	}
	w := 1
	for r := 1; r < len(in); r++ {
		if in[r].Ino != in[w-1].Ino {
			in[w] = in[r]
			w++
		}
	}
	return in[:w]
}

func joinCleanPath(dirPath, name string) string {
	safeName := strings.ReplaceAll(name, "/", "_")
	if safeName == "" || safeName == "." || safeName == ".." {
		safeName = "_invalid_"
	}
	if dirPath == "/" {
		return "/" + safeName
	}
	return dirPath + "/" + safeName
}

// matchesFilter performs strict path-boundary prefix matching:
//   - "/a/b" matches "/a/b" and "/a/b/..." (never "/x/a/b" or "/a/bc")
//   - "subtrees/dir_128" matches "subtrees/dir_128" and "subtrees/dir_128/..."
func matchesFilter(fullPath, filter string) bool {
	if filter == "" {
		return true
	}
	if filter == "/" {
		return strings.HasPrefix(fullPath, "/")
	}
	f := strings.TrimRight(filter, "/")
	return fullPath == f || strings.HasPrefix(fullPath, f+"/")
}

// verifyTargetDeviceUUID guards against pointing restore at a wrong disk of identical size.
// First checks primary superblock UUID; if reformatted (mkfs.xfs), samples recorded InodeRec offsets
// and verifies at least one on-disk v5 inode matches manifest.UUID.
func verifyTargetDeviceUUID(devFile *os.File, packDir string, m pack.Manifest) error {
	if m.UUID == "" {
		return nil
	}
	targetUUID, err := pack.ParseUUIDString(m.UUID)
	if err != nil {
		return nil
	}

	sbBuf := make([]byte, 4096)
	if n, err := devFile.ReadAt(sbBuf, 0); err == nil && n >= xfsv5.SuperblockMinSize {
		if sb, err := xfsv5.ParseSuperblock(sbBuf); err == nil && sb.CRCValid && sb.EffectiveMetaUUID() == targetUUID {
			return nil
		}
	}

	// Primary superblock doesn't match (e.g. accidental mkfs.xfs). Sample up to 5 recorded inode offsets.
	inodeSz := int(m.InodeSize)
	if inodeSz < xfsv5.DinodeV5HdrSize {
		inodeSz = 512
	}
	ibuf := make([]byte, inodeSz)
	checked := 0
	for b := 0; b < m.NumBuckets && checked < 5; b++ {
		_ = pack.StreamInodesBucket(packDir, b, func(rec pack.InodeRec) error {
			if checked >= 5 {
				return io.EOF
			}
			checked++
			if _, err := devFile.ReadAt(ibuf, int64(rec.DiskOffset)); err == nil {
				if d, err := xfsv5.ParseDinode(ibuf); err == nil && d.UUID == targetUUID && d.Ino == rec.Ino {
					checked = -1 // signal match found
					return io.EOF
				}
			}
			return nil
		})
		if checked == -1 {
			return nil
		}
	}
	if checked == 0 {
		return nil // empty pack
	}
	return fmt.Errorf("target device UUID mismatch: neither superblock nor sampled inodes match pack UUID %s (wrong disk?)", m.UUID)
}

func uniqueDstPath(outDir, relPath string, ino uint64) (string, error) {
	cleanRel := filepath.Clean(strings.TrimPrefix(relPath, "/"))
	if cleanRel == "." || cleanRel == "" || strings.HasPrefix(cleanRel, "..") {
		return "", fmt.Errorf("unsafe path %q", relPath)
	}
	// Guard against symlink traversal: ensure no existing parent component under outDir is a symlink.
	// If a previously restored symlink or file occupies a parent directory slot, isolate deterministically
	// under _dir_conflict__<name> (keeping all sibling files grouped together) and re-verify via Lstat.
	parts := strings.Split(cleanRel, string(os.PathSeparator))
	cur := outDir
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		next := filepath.Join(cur, seg)
		for attempt := 0; attempt < 8; attempt++ {
			fi, err := os.Lstat(next)
			if err != nil {
				break // does not exist yet; safe to Mkdir
			}
			if fi.IsDir() && (fi.Mode()&os.ModeSymlink) == 0 {
				break // real directory; safe to descend
			}
			if attempt == 0 {
				seg = "_dir_conflict__" + parts[i]
			} else {
				seg = fmt.Sprintf("_dir_conflict_%d__%s", attempt, parts[i])
			}
			next = filepath.Join(cur, seg)
		}
		if fi, err := os.Lstat(next); err == nil && (!fi.IsDir() || (fi.Mode()&os.ModeSymlink) != 0) {
			return "", fmt.Errorf("unsafe symlink parent collision at %q", next)
		}
		if err := os.MkdirAll(next, 0755); err != nil {
			return "", err
		}
		cur = next
	}
	dstPath := filepath.Join(cur, parts[len(parts)-1])
	// Prevent silent overwrite on name collision while preserving file extensions (e.g. "ino_200__dup.txt")
	if _, err := os.Lstat(dstPath); err == nil {
		dir, base := filepath.Split(dstPath)
		dstPath = filepath.Join(dir, fmt.Sprintf("ino_%d__%s", ino, base))
	}
	return dstPath, nil
}

func restoreSymlink(
	devFile *os.File,
	m pack.Manifest,
	rec pack.InodeRec,
	relPath string,
	outDir string,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
) error {
	if _, err := devFile.ReadAt(inodeBuf, int64(rec.DiskOffset)); err != nil {
		return err
	}
	d, err := xfsv5.ParseDinode(inodeBuf)
	if err != nil {
		return err
	}
	var target string
	switch d.Format {
	case xfsv5.DinodeFmtLocal:
		start, end := d.DataForkRange(len(inodeBuf))
		fork := inodeBuf[start:end]
		sz := int(d.Size)
		if sz > len(fork) {
			sz = len(fork)
		}
		target = string(fork[:sz])
	case xfsv5.DinodeFmtExtents:
		exts, err := xfsv5.ParseExtents(inodeBuf, d)
		if err != nil || len(exts) == 0 {
			return fmt.Errorf("symlink extents missing")
		}
		// Remote symlink in XFS v5: each block starts with 56-byte xfs_dsymlink_hdr (magic "XSLM")
		// followed by up to (blockSize - 56) bytes of target path data (supports multi-block symlinks on 512B/1KB FS).
		const xslmHdr = 56
		blk := make([]byte, m.BlockSize)
		var out []byte
		remaining := int(d.Size)
		for _, ext := range exts {
			if remaining <= 0 {
				break
			}
			for b := uint32(0); b < ext.BlockCount && remaining > 0; b++ {
				if _, err := devFile.ReadAt(blk, int64(fsbToOff(ext.StartBlock+uint64(b)))); err != nil {
					return err
				}
				if len(blk) > xslmHdr && string(blk[0:4]) == "XSLM" {
					chunkLen := int(binary.BigEndian.Uint32(blk[20:24]))
					if chunkLen <= 0 || xslmHdr+chunkLen > len(blk) {
						chunkLen = len(blk) - xslmHdr
					}
					if chunkLen > remaining {
						chunkLen = remaining
					}
					out = append(out, blk[xslmHdr:xslmHdr+chunkLen]...)
					remaining -= chunkLen
				} else {
					chunkLen := len(blk)
					if chunkLen > remaining {
						chunkLen = remaining
					}
					out = append(out, blk[:chunkLen]...)
					remaining -= chunkLen
				}
			}
		}
		target = string(out)
	default:
		return fmt.Errorf("unsupported symlink format %d", d.Format)
	}

	dstPath, err := uniqueDstPath(outDir, relPath, rec.Ino)
	if err != nil {
		return err
	}
	if err := os.Symlink(target, dstPath); err != nil {
		return err
	}
	_ = os.Lchown(dstPath, int(rec.UID), int(rec.GID))
	return nil
}

func restoreSingleFile(
	devFile *os.File,
	m pack.Manifest,
	rec pack.InodeRec,
	relPath string,
	outDir string,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
	copyBuf []byte,
	prog *progress.Reporter,
) (uint64, string, error) {
	if _, err := devFile.ReadAt(inodeBuf, int64(rec.DiskOffset)); err != nil {
		return 0, "", err
	}
	prog.AddRead(uint64(len(inodeBuf)))
	d, err := xfsv5.ParseDinode(inodeBuf)
	if err != nil {
		return 0, "", err
	}
	// Guard against TOCTOU window where inode had size>0 during scan but was truncated by xfs_inactive before restore
	if d.IsDeleted() && d.Size == 0 {
		return 0, "", errTruncatedOnDisk
	}

	dstPath, err := uniqueDstPath(outDir, relPath, rec.Ino)
	if err != nil {
		return 0, "", err
	}

	outFile, err := os.Create(dstPath)
	if err != nil {
		return 0, "", err
	}
	defer outFile.Close()

	var totalWritten uint64
	if d.Size > 0 {
		exts, err := xfsv5.ReadAllExtents(devFile, inodeBuf, d, m.BlockSize, fsbToOff)
		if err != nil {
			return 0, dstPath, err
		}
		blkSz := uint64(m.BlockSize)

		for _, ext := range exts {
			if ext.Unwritten || ext.BlockCount == 0 {
				continue
			}
			fileOff := ext.StartOff * blkSz
			if fileOff >= d.Size {
				continue
			}
			extBytes := uint64(ext.BlockCount) * blkSz
			if fileOff+extBytes > d.Size {
				extBytes = d.Size - fileOff
			}
			srcOff := fsbToOff(ext.StartBlock)

			var copied uint64
			for copied < extBytes {
				chunk := uint64(len(copyBuf))
				if copied+chunk > extBytes {
					chunk = extBytes - copied
				}
				n, rerr := devFile.ReadAt(copyBuf[:chunk], int64(srcOff+copied))
				if rerr != nil && rerr != io.EOF {
					return totalWritten, dstPath, rerr
				}
				if n == 0 {
					break
				}
				prog.AddRead(uint64(n))
				if _, werr := outFile.WriteAt(copyBuf[:n], int64(fileOff+copied)); werr != nil {
					return totalWritten, dstPath, werr
				}
				prog.AddWrite(uint64(n))
				prog.AddDone(uint64(n))
				copied += uint64(n)
				totalWritten += uint64(n)
			}
		}

		if err := outFile.Truncate(int64(d.Size)); err != nil {
			return totalWritten, dstPath, err
		}
	}

	// Best-effort restore POSIX mode, uid/gid, and mtime
	if rec.Mode != 0 {
		_ = outFile.Chmod(os.FileMode(rec.Mode & 07777))
	}
	_ = outFile.Close()
	_ = os.Lchown(dstPath, int(rec.UID), int(rec.GID))
	if rec.MTimeSec > 0 {
		mt := time.Unix(rec.MTimeSec, 0)
		_ = os.Chtimes(dstPath, mt, mt)
	}
	return totalWritten, dstPath, nil
}

func restoreFromJournalExtents(
	devFile *os.File,
	m pack.Manifest,
	je pack.JournalExtRec,
	relPath string,
	outDir string,
	fsbToOff xfsv5.FSBConverter,
	copyBuf []byte,
	prog *progress.Reporter,
) (uint64, string, error) {
	dstPath, err := uniqueDstPath(outDir, relPath, je.Ino)
	if err != nil {
		return 0, "", err
	}
	outFile, err := os.Create(dstPath)
	if err != nil {
		return 0, "", err
	}
	defer outFile.Close()

	var totalWritten uint64
	blkSz := uint64(m.BlockSize)
	for _, ext := range je.Extents {
		if ext.Unwritten || ext.BlockCount == 0 {
			continue
		}
		fileOff := ext.StartOff * blkSz
		if fileOff >= je.Size {
			continue
		}
		extBytes := uint64(ext.BlockCount) * blkSz
		if fileOff+extBytes > je.Size {
			extBytes = je.Size - fileOff
		}
		srcOff := fsbToOff(ext.StartBlock)
		var copied uint64
		for copied < extBytes {
			chunk := uint64(len(copyBuf))
			if copied+chunk > extBytes {
				chunk = extBytes - copied
			}
			n, rerr := devFile.ReadAt(copyBuf[:chunk], int64(srcOff+copied))
			if rerr != nil && rerr != io.EOF {
				return totalWritten, dstPath, rerr
			}
			if n == 0 {
				break
			}
			prog.AddRead(uint64(n))
			if _, werr := outFile.WriteAt(copyBuf[:n], int64(fileOff+copied)); werr != nil {
				return totalWritten, dstPath, werr
			}
			prog.AddWrite(uint64(n))
			prog.AddDone(uint64(n))
			copied += uint64(n)
			totalWritten += uint64(n)
		}
	}
	if err := outFile.Truncate(int64(je.Size)); err != nil {
		return totalWritten, dstPath, err
	}
	if je.Mode != 0 {
		_ = outFile.Chmod(os.FileMode(je.Mode & 07777))
	}
	_ = outFile.Close()
	_ = os.Lchown(dstPath, int(je.UID), int(je.GID))
	if je.MTimeSec > 0 {
		mt := time.Unix(je.MTimeSec, 0)
		_ = os.Chtimes(dstPath, mt, mt)
	}
	return totalWritten, dstPath, nil
}

// restoreFromResidualFork salvages a deleted file whose header (mode/size/nextents) was zeroed by xfs_inactive
// and whose Journal entry has rolled over, by decoding untouched bmbt_rec_t extents left in data fork (offset 176+).
// Output is block-aligned (last block may contain trailing NUL padding since exact di_size was zeroed).
func restoreFromResidualFork(
	devFile *os.File,
	m pack.Manifest,
	rec pack.InodeRec,
	relPath string,
	outDir string,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
	copyBuf []byte,
	prog *progress.Reporter,
) (uint64, string, error) {
	if _, err := devFile.ReadAt(inodeBuf, int64(rec.DiskOffset)); err != nil {
		return 0, "", err
	}
	prog.AddRead(uint64(len(inodeBuf)))
	d, err := xfsv5.ParseDinode(inodeBuf)
	if err != nil {
		return 0, "", err
	}
	var exts []xfsv5.Extent
	if d.Format == xfsv5.DinodeFmtBTree {
		exts = xfsv5.ParseResidualBTreeExtents(devFile, inodeBuf, d, m.BlockSize, m.AGCount, m.AGBlocks, m.AGBlkLog, fsbToOff)
	} else {
		exts = xfsv5.ParseResidualExtents(inodeBuf, d, m.AGCount, m.AGBlocks, m.AGBlkLog)
		// Fallback: some kernels reset di_format to EXTENTS on unlink while leaving a residual xfs_bmdr_block root in data fork
		if len(exts) == 0 {
			exts = xfsv5.ParseResidualBTreeExtents(devFile, inodeBuf, d, m.BlockSize, m.AGCount, m.AGBlocks, m.AGBlkLog, fsbToOff)
		}
	}
	if len(exts) == 0 {
		return 0, "", errTruncatedOnDisk
	}

	var maxEndBlk uint64
	for _, e := range exts {
		if end := e.StartOff + uint64(e.BlockCount); end > maxEndBlk {
			maxEndBlk = end
		}
	}
	je := pack.JournalExtRec{
		Ino:      rec.Ino,
		Size:     maxEndBlk * uint64(m.BlockSize),
		MTimeSec: rec.MTimeSec,
		UID:      rec.UID,
		GID:      rec.GID,
		Mode:     0644,
		Extents:  exts,
	}
	return restoreFromJournalExtents(devFile, m, je, relPath, outDir, fsbToOff, copyBuf, prog)
}

// resolveResidualExtents decodes untouched residual extents (FMT_EXTENTS or FMT_BTREE) from a deleted
// inode once and returns both the extents and their block-aligned byte size.
func resolveResidualExtents(
	devFile *os.File,
	m pack.Manifest,
	rec pack.InodeRec,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
) ([]xfsv5.Extent, uint64) {
	if devFile == nil || m.AGBlocks == 0 || m.BlockSize == 0 {
		return nil, 0
	}
	if _, err := devFile.ReadAt(inodeBuf, int64(rec.DiskOffset)); err != nil {
		return nil, 0
	}
	d, err := xfsv5.ParseDinode(inodeBuf)
	if err != nil {
		return nil, 0
	}
	var exts []xfsv5.Extent
	if d.Format == xfsv5.DinodeFmtBTree {
		exts = xfsv5.ParseResidualBTreeExtents(devFile, inodeBuf, d, m.BlockSize, m.AGCount, m.AGBlocks, m.AGBlkLog, fsbToOff)
	} else {
		exts = xfsv5.ParseResidualExtents(inodeBuf, d, m.AGCount, m.AGBlocks, m.AGBlkLog)
		if len(exts) == 0 {
			exts = xfsv5.ParseResidualBTreeExtents(devFile, inodeBuf, d, m.BlockSize, m.AGCount, m.AGBlocks, m.AGBlkLog, fsbToOff)
		}
	}
	if len(exts) == 0 {
		return nil, 0
	}
	var maxEndBlk uint64
	for _, e := range exts {
		if end := e.StartOff + uint64(e.BlockCount); end > maxEndBlk {
			maxEndBlk = end
		}
	}
	return exts, maxEndBlk * uint64(m.BlockSize)
}

func estimateResidualSize(
	devFile *os.File,
	m pack.Manifest,
	rec pack.InodeRec,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
) uint64 {
	_, sz := resolveResidualExtents(devFile, m, rec, fsbToOff, inodeBuf)
	return sz
}

func inodeAG(ino uint64, m pack.Manifest) int64 {
	if m.InodeSize == 0 || m.BlockSize < uint32(m.InodeSize) || m.AGBlkLog == 0 {
		return -1
	}
	inoPerBlkLog := log2Uint64(uint64(m.BlockSize) / uint64(m.InodeSize))
	return int64(ino >> (uint(m.AGBlkLog) + inoPerBlkLog))
}

func withAGPrefix(relPath string, agNo int64, groupByAG bool) string {
	if !groupByAG {
		return relPath
	}
	prefix := "ag_unknown"
	if agNo >= 0 {
		prefix = fmt.Sprintf("ag_%03d", agNo)
	}
	clean := strings.TrimPrefix(relPath, "/")
	if clean == "" {
		return prefix
	}
	return prefix + "/" + clean
}

func formatMTime(sec int64) string {
	if sec <= 0 {
		return "-"
	}
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}

func getFileOrDevSize(f *os.File) (uint64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if fi.Size() > 0 {
		return uint64(fi.Size()), nil
	}
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	_, _ = f.Seek(0, io.SeekStart)
	return uint64(end), nil
}
