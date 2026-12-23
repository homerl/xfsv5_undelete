// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package main

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"xfsv5_undelete/internal/device"
	"xfsv5_undelete/internal/graph"
	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/progress"
	"xfsv5_undelete/internal/restore"
	"xfsv5_undelete/internal/scanner"
	"xfsv5_undelete/internal/xfsv5"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "inspect":
		err = cmdInspect(os.Args[2:])
	case "uuids":
		err = cmdUUIDs(os.Args[2:])
	case "scan":
		err = cmdScan(os.Args[2:])
	case "merge":
		err = cmdMerge(os.Args[2:])
	case "build":
		err = cmdBuild(os.Args[2:])
	case "dump":
		err = cmdDump(os.Args[2:])
	case "restore":
		err = cmdRestore(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`xfsv5_undelete - XFS v5 metadata recovery tool (see SPEC.txt)

Usage:
  xfsv5_undelete inspect <device|image|mountpoint>        Inspect XFS v5 superblock & geometry
  xfsv5_undelete uuids   [-limit 1G] <target>             Discover all XFS v5 UUIDs on target
  xfsv5_undelete scan    [flags] <target>                 Scan XFS v5 metadata into a shard pack
  xfsv5_undelete merge   -out <dir> <pack1> <pack2>...    Merge parallel/range scan shard packs
  xfsv5_undelete build   [-tsv dirs.tsv] <pack-dir>       Build global directory skeleton graph
  xfsv5_undelete dump    [-out dump.tsv] <pack-dir>       Dump global readable catalog (with AG, mtime, status)
  xfsv5_undelete restore [flags] <pack-dir>               Sort-Merge Join & restore selected files`)
}

func cmdInspect(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: xfsv5_undelete inspect <device|image|mountpoint>")
	}
	resolved, err := resolveAndWarn(args[0])
	if err != nil {
		return err
	}
	f, err := os.Open(resolved.DevicePath)
	if err != nil {
		return fmt.Errorf("open %s: %w", resolved.DevicePath, err)
	}
	defer f.Close()

	buf := make([]byte, 4096)
	if _, err := f.ReadAt(buf, 0); err != nil {
		return fmt.Errorf("read superblock: %w", err)
	}
	sb, err := xfsv5.ParseSuperblock(buf)
	if err != nil {
		return err
	}

	fmt.Printf("Device:        %s\n", resolved.DevicePath)
	if resolved.MountPoint != "" {
		fmt.Printf("MountPoint:    %s (ro=%v)\n", resolved.MountPoint, resolved.ReadOnly)
	}
	fmt.Printf("Label:         %q\n", sb.FName)
	fmt.Printf("UUID:          %s\n", sb.UUID)
	fmt.Printf("MetaUUID:      %s\n", sb.EffectiveMetaUUID())
	fmt.Printf("CRC32C Valid:  %v (0x%08x)\n", sb.CRCValid, sb.CRC)
	fmt.Printf("BlockSize:     %d (DirBlockSize=%d, SectSize=%d, LogSectSize=%d)\n", sb.BlockSize, sb.DirBlockSize(), sb.SectSize, sb.EffectiveLogSectSize())
	fmt.Printf("InodeSize:     %d (InoPerBlock=%d)\n", sb.InodeSize, sb.InoPerBlock)
	fmt.Printf("AG Geometry:   AGCount=%d, AGBlocks=%d, DBlocks=%d\n", sb.AGCount, sb.AGBlocks, sb.DBlocks)
	fmt.Printf("RootIno:       %d (MaxIno=%d, fits32bit=%v)\n", sb.RootIno, sb.MaxIno(), sb.MaxIno() <= (1<<32))
	fmt.Printf("Features:      ftype=%v, bigtime=%v, nrext64=%v\n",
		sb.HasFType(),
		(sb.FeaturesIncomp&xfsv5.FeatIncompatBigtime) != 0,
		(sb.FeaturesIncomp&xfsv5.FeatIncompatNrext64) != 0,
	)
	return nil
}

func cmdUUIDs(args []string) error {
	fs := flag.NewFlagSet("uuids", flag.ContinueOnError)
	limitStr := fs.String("limit", "0", "max bytes to scan (e.g. 512M, 4G; 0 = entire device)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: xfsv5_undelete uuids [-limit 1G] <target>")
	}
	limit, err := parseByteSize(*limitStr)
	if err != nil {
		return err
	}
	resolved, err := resolveAndWarn(fs.Arg(0))
	if err != nil {
		return err
	}
	counts, err := scanner.DiscoverUUIDs(resolved.DevicePath, limit)
	if err != nil {
		return err
	}
	if len(counts) == 0 {
		fmt.Println("No valid XFS v5 metadata UUIDs found.")
		return nil
	}
	fmt.Println("Discovered XFS v5 UUIDs (uuid -> valid metadata hits):")
	for u, c := range counts {
		fmt.Printf("  %s  (%d hits)\n", u, c)
	}
	return nil
}

func cmdScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	outDir := fs.String("out", "./scan_pack", "output directory for scan shard pack")
	uuidStr := fs.String("uuid", "", "target XFS v5 UUID (optional if primary superblock is intact)")
	workers := fs.Int("workers", 1, "parallel scan workers (default 1; increase for RAID/NVMe/SAN)")
	rangeStr := fs.String("range", "", "optional byte range start:end (e.g. 0:100G)")
	buckets := fs.Int("buckets", pack.DefaultBuckets, "number of hash buckets for file/inode streams (power of 2)")
	tier2 := fs.Bool("tier2", false, "enable Tier 2 heuristic salvage (bad-CRC dir blocks, >32-bit 0xffff)")
	resume := fs.Bool("resume", false, "resume interrupted scan from manifest.json checkpoint in -out")
	ckptStr := fs.String("checkpoint", "64M", "checkpoint flush interval per worker (e.g. 64M, 256M)")
	journal := fs.Bool("journal", true, "scan internal XFS v5 Journal to recover historical Shortform directories")
	fast := fs.Bool("fast", false, "fast targeted rm -rf mode: walk AG AGI/inobt + active dirs + Journal only")
	journalOnly := fs.Bool("journal-only", false, "sub-second online recovery: scan only internal Journal (+ optional -dir)")
	targetDir := fs.String("dir", "", "optional parent directory path to salvage with -journal-only (e.g. /tree/bigdir)")
	blkSzStr := fs.String("block-size", "0", "override filesystem block size for reformatted disks (512..65536; 0=auto)")
	dirBlkStr := fs.String("dir-bsize", "0", "override directory block size for reformatted disks (e.g. 4096, 8192; 0=auto)")
	inoSzFlag := fs.Int("inode-size", 0, "override inode size for reformatted disks (512, 1024, 2048; 0=auto)")
	showProgress := fs.Bool("progress", true, "display live progress bar with R/W speed and ETA")
	memLimitStr := fs.String("mem-limit", "2G", "soft memory limit to prevent OOM on huge volumes (e.g. 2G, 4G)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: xfsv5_undelete scan [flags] <device|image|mountpoint>")
	}
	if _, err := applyMemLimit(*memLimitStr); err != nil {
		return err
	}

	blkSz, err := parseByteSize(*blkSzStr)
	if err != nil {
		return fmt.Errorf("invalid -block-size %q: %w", *blkSzStr, err)
	}
	if blkSz != 0 && (blkSz < 512 || blkSz > 65536 || (blkSz&(blkSz-1)) != 0) {
		return fmt.Errorf("invalid -block-size %d (must be 0 or power of 2 in 512..65536)", blkSz)
	}
	dirBlkSz, err := parseByteSize(*dirBlkStr)
	if err != nil {
		return fmt.Errorf("invalid -dir-bsize %q: %w", *dirBlkStr, err)
	}
	if *inoSzFlag != 0 && *inoSzFlag != 512 && *inoSzFlag != 1024 && *inoSzFlag != 2048 {
		return fmt.Errorf("invalid -inode-size %d (must be 0, 512, 1024, or 2048)", *inoSzFlag)
	}

	ckptBytes, err := parseByteSize(*ckptStr)
	if err != nil {
		return err
	}
	resolved, err := resolveAndWarn(fs.Arg(0))
	if err != nil {
		return err
	}
	if *journalOnly && resolved.MountPoint != "" && !resolved.ReadOnly {
		fmt.Fprintf(os.Stderr, "TIP: For live mounted recovery, run 'sync -f %s' (or brief 'fsfreeze -f %s') first to flush XFS CIL to Journal.\n",
			resolved.MountPoint, resolved.MountPoint)
	}

	// Normalize -dir if user passed a full path under MountPoint (e.g. /mnt/data/tree/bigdir -> /tree/bigdir)
	normDir := *targetDir
	if normDir != "" && resolved.MountPoint != "" && resolved.MountPoint != "/" {
		if strings.HasPrefix(normDir, resolved.MountPoint+"/") {
			normDir = strings.TrimPrefix(normDir, resolved.MountPoint)
		} else if normDir == resolved.MountPoint {
			normDir = "/"
		}
	}

	var prog *progress.Reporter
	if *showProgress {
		prog = progress.Start("scan", 0, "inodes")
		defer prog.Finish()
	}

	opts := scanner.Options{
		DevicePath:      resolved.DevicePath,
		OutputDir:       *outDir,
		Workers:         *workers,
		BlockSize:       uint32(blkSz),
		DirBlockSize:    uint32(dirBlkSz),
		InodeSize:       uint16(*inoSzFlag),
		NumBuckets:      *buckets,
		AllowTier2:      *tier2,
		ParseUnused:     true,
		Resume:          *resume,
		CheckpointBytes: ckptBytes,
		ScanJournal:     *journal,
		FastMode:        *fast,
		JournalOnly:     *journalOnly,
		TargetDir:       normDir,
		Progress:        prog,
	}

	if *uuidStr != "" {
		u, err := pack.ParseUUIDString(*uuidStr)
		if err != nil {
			return err
		}
		opts.TargetUUID = &u
	}
	if *rangeStr != "" {
		s, e, err := parseRange(*rangeStr)
		if err != nil {
			return err
		}
		opts.RangeStart = s
		opts.RangeEnd = e
	}

	m, err := scanner.Run(opts)
	prog.Finish()
	if err != nil {
		return err
	}
	fmt.Printf("Scan complete -> %s\n", *outDir)
	fmt.Printf("  UUID:       %s\n", m.UUID)
	fmt.Printf("  DirEdges:   %d\n", m.DirEdges)
	fmt.Printf("  FileEdges:  %d\n", m.FileEdges)
	fmt.Printf("  Inodes:     %d (deleted=%d)\n", m.Inodes, m.DeletedInos)
	fmt.Printf("  Ranges:     %d shard(s) recorded\n", len(m.Ranges))
	return nil
}

func cmdMerge(args []string) error {
	fs := flag.NewFlagSet("merge", flag.ContinueOnError)
	outDir := fs.String("out", "", "destination merged pack directory (required)")
	memLimitStr := fs.String("mem-limit", "2G", "soft memory limit to prevent OOM (e.g. 2G, 4G)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outDir == "" || fs.NArg() < 2 {
		return fmt.Errorf("usage: xfsv5_undelete merge -out <merged-dir> <pack1> <pack2> [...]")
	}
	if _, err := applyMemLimit(*memLimitStr); err != nil {
		return err
	}
	m, err := pack.Merge(*outDir, fs.Args())
	if err != nil {
		return err
	}
	fmt.Printf("Merged %d packs -> %s\n", fs.NArg(), *outDir)
	fmt.Printf("  UUID:       %s\n", m.UUID)
	fmt.Printf("  DirEdges:   %d\n", m.DirEdges)
	fmt.Printf("  FileEdges:  %d\n", m.FileEdges)
	fmt.Printf("  Inodes:     %d (deleted=%d)\n", m.Inodes, m.DeletedInos)
	return nil
}

func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	tsvPath := fs.String("tsv", "", "optional path to export directory paths as TSV")
	maxTier := fs.Int("tier", 1, "max confidence tier (1=certain, 2=inferred, 3=orphan chunk clustering)")
	memLimitStr := fs.String("mem-limit", "2G", "soft memory limit to prevent OOM (e.g. 2G, 4G)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := validateTier(*maxTier); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: xfsv5_undelete build [-tier 1|2|3] [-tsv dirs.tsv] <pack-dir>")
	}
	if _, err := applyMemLimit(*memLimitStr); err != nil {
		return err
	}
	skel, err := graph.BuildWithTier(fs.Arg(0), uint8(*maxTier))
	if err != nil {
		return err
	}
	subtrees := skel.SubtreeRoots()
	fmt.Printf("Directory Skeleton Built:\n")
	fmt.Printf("  Total Directories: %d\n", len(skel.Nodes))
	fmt.Printf("  RootIno:           %d\n", skel.RootIno)
	fmt.Printf("  Orphaned Subtrees: %d\n", len(subtrees))
	fmt.Printf("  AltParentEdges:    %d\n", len(skel.AltEdges))

	if *tsvPath != "" {
		if err := skel.ExportTSV(*tsvPath); err != nil {
			return err
		}
		fmt.Printf("  Exported TSV:      %s\n", *tsvPath)
	}
	return nil
}

func cmdDump(args []string) error {
	fs := flag.NewFlagSet("dump", flag.ContinueOnError)
	outPath := fs.String("out", "", "output dump file path (default: stdout)")
	filter := fs.String("filter", "", "optional strict path prefix filter")
	maxTier := fs.Int("tier", 1, "max confidence tier (1=certain, 2=inferred, 3=orphan chunk clustering)")
	orphans := fs.Bool("orphans", false, "include orphan files in dump output")
	memLimitStr := fs.String("mem-limit", "2G", "soft memory limit; oversized buckets auto-spill to disk (default 2G)")
	spillDir := fs.String("spill-dir", ".", "directory for oversized bucket temporary spill files (default current dir)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := validateTier(*maxTier); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: xfsv5_undelete dump [-out dump.tsv] [-tier 1|2|3] [-orphans] <pack-dir>")
	}
	memLimit, err := applyMemLimit(*memLimitStr)
	if err != nil {
		return err
	}

	opts := restore.Options{
		PackDir:        fs.Arg(0),
		ExportListTSV:  *outPath,
		FilterPrefix:   *filter,
		MaxTier:        uint8(*maxTier),
		IncludeOrphans: *orphans,
		MemLimitBytes:  memLimit,
		SpillDir:       *spillDir,
		DryRun:         true,
	}
	if *outPath == "" {
		opts.ExportWriter = os.Stdout
	}

	stats, err := restore.Run(opts)
	if err != nil {
		return err
	}
	if *outPath != "" {
		fmt.Fprintf(os.Stderr, "Dump complete -> %s (matched=%d, orphans=%d, spilled_buckets=%d)\n",
			*outPath, stats.MatchedFiles, stats.OrphanFiles, stats.SpilledBuckets)
	}
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	outDir := fs.String("out", "", "destination directory to restore files into")
	devPath := fs.String("device", "", "override backing device/image/mountpoint (defaults to manifest target)")
	tsvPath := fs.String("tsv", "", "optional path to export matched file paths as TSV")
	importTSV := fs.String("import-tsv", "", "optional full or truncated dump TSV manifest for targeted restore")
	filter := fs.String("filter", "", "optional strict path prefix filter (e.g. /project/src or subtrees/dir_128)")
	maxTier := fs.Int("tier", 1, "max confidence tier (1=certain, 2=inferred, 3=orphan chunk clustering)")
	orphans := fs.Bool("orphans", false, "also export orphan files without directory path into orphans/ (or Tier 3 clusters)")
	byAG := fs.Bool("by-ag", false, "group restored files under ag_XXX/ subdirectories to isolate identical relative paths across XFS groups")
	memLimitStr := fs.String("mem-limit", "2G", "soft memory limit; oversized buckets auto-spill to disk (default 2G)")
	spillDir := fs.String("spill-dir", ".", "directory for oversized bucket temporary spill files (default current dir)")
	dryRun := fs.Bool("dry-run", false, "perform Sort-Merge Join and list without writing file contents")
	showProgress := fs.Bool("progress", true, "display live progress bar with R/W speed and ETA")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := validateTier(*maxTier); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: xfsv5_undelete restore [flags] <pack-dir>")
	}
	if !*dryRun && *outDir == "" && *tsvPath == "" {
		return fmt.Errorf("specify -out <dir>, -tsv <file>, or -dry-run")
	}
	memLimit, err := applyMemLimit(*memLimitStr)
	if err != nil {
		return err
	}

	resolvedDev := ""
	if *devPath != "" {
		res, err := resolveAndWarn(*devPath)
		if err != nil {
			return err
		}
		resolvedDev = res.DevicePath
	}

	var prog *progress.Reporter
	if *showProgress && !*dryRun && *outDir != "" {
		prog = progress.Start("restore", 0, "files")
		defer prog.Finish()
	}

	stats, err := restore.Run(restore.Options{
		PackDir:        fs.Arg(0),
		DevicePath:     resolvedDev,
		OutDir:         *outDir,
		ExportListTSV:  *tsvPath,
		ImportListTSV:  *importTSV,
		FilterPrefix:   *filter,
		MaxTier:        uint8(*maxTier),
		IncludeOrphans: *orphans,
		GroupByAG:      *byAG,
		MemLimitBytes:  memLimit,
		SpillDir:       *spillDir,
		DryRun:         *dryRun,
		Progress:       prog,
	})
	prog.Finish()
	if err != nil {
		return err
	}
	fmt.Printf("Restore complete:\n")
	fmt.Printf("  MatchedFiles:     %d\n", stats.MatchedFiles)
	fmt.Printf("  RestoredFiles:    %d (%d bytes, journal_salvaged=%d, residual_fork=%d)\n",
		stats.RestoredFiles, stats.BytesRestored, stats.JournalSalvaged, stats.ResidualSalvaged)
	fmt.Printf("  RestoredSymlinks: %d\n", stats.RestoredSymlinks)
	fmt.Printf("  RestoredDirs:     %d\n", stats.RestoredDirs)
	fmt.Printf("  TruncatedDeleted: %d (zero-size deleted inodes: truncated by xfs_inactive or originally empty, absent from Journal)\n", stats.TruncatedDeleted)
	fmt.Printf("  SpecialSkipped:   %d (fifo/socket/device)\n", stats.SpecialSkipped)
	fmt.Printf("  OrphanFiles:      %d (tier3_clustered=%d)\n", stats.OrphanFiles, stats.ClusteredOrphans)
	fmt.Printf("  SpilledBuckets:   %d (auto sub-bucketed under -mem-limit)\n", stats.SpilledBuckets)
	fmt.Printf("  SkippedFiles:     %d\n", stats.SkippedFiles)
	fmt.Printf("  FailedFiles:      %d\n", stats.FailedFiles)
	return nil
}

func applyMemLimit(s string) (uint64, error) {
	b, err := parseByteSize(s)
	if err != nil {
		return 0, fmt.Errorf("invalid -mem-limit %q: %w", s, err)
	}
	if b > 0 {
		debug.SetMemoryLimit(int64(b))
	}
	return b, nil
}

func resolveAndWarn(target string) (*device.ResolvedTarget, error) {
	resolved, err := device.Resolve(target)
	if err != nil {
		return nil, err
	}
	if resolved.MountPoint != "" && !resolved.ReadOnly {
		fmt.Fprintf(os.Stderr, "WARNING: %s is mounted read-write on %s!\n", resolved.DevicePath, resolved.MountPoint)
		fmt.Fprintf(os.Stderr, "         XFS metadata may still reside in the dirty journal (even after 'sync').\n")
		fmt.Fprintf(os.Stderr, "         Strongly recommend 'umount %s' or 'mount -o remount,ro %s' before scanning.\n",
			resolved.MountPoint, resolved.MountPoint)
	}
	return resolved, nil
}

func parseRange(s string) (uint64, uint64, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid range %q (expected start:end)", s)
	}
	start, err := parseByteSize(parts[0])
	if err != nil {
		return 0, 0, err
	}
	end, err := parseByteSize(parts[1])
	if err != nil {
		return 0, 0, err
	}
	return start, end, nil
}

func validateTier(tier int) error {
	if tier < 1 || tier > 3 {
		return fmt.Errorf("invalid -tier %d: must be 1, 2, or 3", tier)
	}
	return nil
}

func parseByteSize(s string) (uint64, error) {
	raw := s
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	mult := uint64(1)
	for _, suf := range []struct {
		suffix string
		factor uint64
	}{
		{"TIB", 1 << 40}, {"TB", 1 << 40}, {"T", 1 << 40},
		{"GIB", 1 << 30}, {"GB", 1 << 30}, {"G", 1 << 30},
		{"MIB", 1 << 20}, {"MB", 1 << 20}, {"M", 1 << 20},
		{"KIB", 1 << 10}, {"KB", 1 << 10}, {"K", 1 << 10},
		{"B", 1},
	} {
		if strings.HasSuffix(s, suf.suffix) {
			mult = suf.factor
			s = strings.TrimSpace(s[:len(s)-len(suf.suffix)])
			break
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid byte size %q: %w", raw, err)
	}
	if mult > 1 && v > ^uint64(0)/mult {
		return 0, fmt.Errorf("byte size %q overflows uint64", raw)
	}
	return v * mult, nil
}
