// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package scanner

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"

	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/progress"
	"xfsv5_undelete/internal/xfsv5"
)

// Options configures a scan run.
type Options struct {
	DevicePath      string
	OutputDir       string
	TargetUUID      *xfsv5.UUID        // If nil, uses superblock EffectiveMetaUUID()
	Workers         int                // Default 1 (single-threaded sequential)
	RangeStart      uint64             // Inclusive byte offset (0 = start of device)
	RangeEnd        uint64             // Exclusive byte offset (0 = end of device)
	NumBuckets      int                // Hash buckets (default 256)
	BlockSize       uint32             // Override filesystem block size (default 4096 or from superblock)
	DirBlockSize    uint32             // Override dir block size (default 4096 or from superblock)
	InodeSize       uint16             // Override inode size (default 512 or from superblock)
	AllowTier2      bool               // Enable Tier 2 heuristic salvage (bad-CRC dir blocks, >32-bit 0xffff entries)
	ParseUnused     bool               // Parse 0xffff unused directory entries (default true)
	Resume          bool               // Resume from existing manifest.json checkpoint in OutputDir
	CheckpointBytes uint64             // Flush & save checkpoint every N bytes per worker (default 64MB)
	ScanJournal     bool               // Scan internal XFS v5 Journal to recover historical Shortform dir snapshots
	FastMode        bool               // Targeted rm -rf acceleration: walk AG AGI/inobt + active dirs + Journal only
	JournalOnly     bool               // Sub-second online recovery: scan only Journal (+ optional TargetDir)
	TargetDir       string             // Optional filesystem-relative parent directory path to salvage with -journal-only
	Progress        *progress.Reporter // Optional real-time progress bar (nil = silent)
}

// Run executes a sequential or parallel XFS v5 metadata scan and writes a shard pack to opts.OutputDir.
func Run(opts Options) (pack.Manifest, error) {
	var zeroManifest pack.Manifest

	f, err := os.Open(opts.DevicePath)
	if err != nil {
		return zeroManifest, fmt.Errorf("open %s: %w", opts.DevicePath, err)
	}
	defer f.Close()

	devSize, err := deviceByteSize(f)
	if err != nil {
		return zeroManifest, fmt.Errorf("determine size of %s: %w", opts.DevicePath, err)
	}

	// Try reading primary superblock at offset 0 (may be corrupted or newly formatted by mkfs.xfs).
	var sb *xfsv5.Superblock
	sbBuf := make([]byte, 4096)
	if n, err := f.ReadAt(sbBuf, 0); err == nil && n >= xfsv5.SuperblockMinSize {
		if parsed, err := xfsv5.ParseSuperblock(sbBuf); err == nil && parsed.CRCValid {
			sb = parsed
		}
	}

	if opts.JournalOnly {
		if sb == nil {
			return zeroManifest, fmt.Errorf("-journal-only requires an intact primary XFS v5 superblock")
		}
		return runJournalOnlyScan(f, sb, devSize, opts)
	}
	if sb != nil && opts.FastMode {
		return runFastScan(f, sb, devSize, opts)
	}
	if opts.FastMode && sb == nil {
		return zeroManifest, fmt.Errorf("fast mode requires an intact primary XFS v5 superblock")
	}

	var targetUUID xfsv5.UUID
	var blockSize uint32 = 4096
	var dirBlockSize uint32 = 4096
	var inodeSize uint16 = 512
	var agBlocks uint32
	var agCount uint32
	var agBlkLog uint8
	var rootIno uint64
	var maxIno uint64
	hasFType := true

	if sb != nil {
		// Only inherit geometry/block sizes from primary superblock when scanning its own UUID.
		// If the user targets an older UUID (accidental mkfs.xfs), do not pollute scan steps with the new SB.
		if opts.TargetUUID == nil || *opts.TargetUUID == sb.EffectiveMetaUUID() {
			blockSize = sb.BlockSize
			dirBlockSize = sb.DirBlockSize()
			inodeSize = sb.InodeSize
			hasFType = sb.HasFType()
			agBlocks = sb.AGBlocks
			agCount = sb.AGCount
			agBlkLog = sb.AGBlkLog
			rootIno = sb.RootIno
			maxIno = sb.MaxIno()
		}
		targetUUID = sb.EffectiveMetaUUID()
	}

	if opts.TargetUUID != nil {
		targetUUID = *opts.TargetUUID
	} else if sb == nil {
		return zeroManifest, fmt.Errorf("primary superblock invalid and no --uuid provided; run with --uuid or uuids subcommand first")
	}

	if opts.BlockSize > 0 {
		blockSize = opts.BlockSize
	}
	if opts.DirBlockSize > 0 {
		dirBlockSize = opts.DirBlockSize
	}
	if opts.InodeSize > 0 {
		inodeSize = opts.InodeSize
	}
	if opts.Workers <= 0 {
		opts.Workers = 1
	}
	if opts.NumBuckets <= 0 {
		opts.NumBuckets = pack.DefaultBuckets
	}

	rangeStart := opts.RangeStart
	rangeEnd := opts.RangeEnd
	if rangeEnd == 0 || rangeEnd > devSize {
		rangeEnd = devSize
	}
	if rangeStart >= rangeEnd {
		return zeroManifest, fmt.Errorf("invalid scan range [%d, %d)", rangeStart, rangeEnd)
	}

	// Align rangeStart down to blockSize
	align := uint64(blockSize)
	rangeStart = (rangeStart / align) * align

	manifest := pack.Manifest{
		ScanMode:     "full",
		UUID:         targetUUID.String(),
		Target:       opts.DevicePath,
		DeviceSize:   devSize,
		BlockSize:    blockSize,
		DirBlockSize: dirBlockSize,
		InodeSize:    inodeSize,
		AGBlocks:     agBlocks,
		AGCount:      agCount,
		AGBlkLog:     agBlkLog,
		RootIno:      rootIno,
		MaxIno:       maxIno,
		NumBuckets:   opts.NumBuckets,
	}

	w, err := pack.OpenOrCreateWriter(opts.OutputDir, manifest, opts.Resume)
	if err != nil {
		return zeroManifest, err
	}
	defer w.Close()
	if opts.Progress != nil {
		w.SetWriteObserver(opts.Progress.AddWrite)
	}

	// Determine remaining unscanned ranges (for --resume, skip already checkpointed ranges).
	targetRange := pack.ByteRange{Start: rangeStart, End: rangeEnd}
	pendingRanges := []pack.ByteRange{targetRange}
	if opts.Resume {
		pendingRanges = pack.SubtractRanges(targetRange, w.Manifest().Ranges)
		if len(pendingRanges) == 0 {
			// If ranges finished before a crash but Journal hadn't been scanned yet, complete Journal now.
			if opts.ScanJournal && !w.Manifest().JournalScanned && sb != nil && sb.LogBlocks > 0 && sb.EffectiveMetaUUID() == targetUUID {
				logOff := sb.FSBToByteOffset(sb.LogStart)
				logSize := uint64(sb.LogBlocks) * uint64(sb.BlockSize)
				if err := scanJournalIntoPack(f, logOff, logSize, sb.EffectiveLogSectSize(), sb.BlockSize, sb.UUID, targetUUID, hasFType, w); err != nil {
					return zeroManifest, fmt.Errorf("scan journal: %w", err)
				}
				w.MarkJournalScanned()
				if err := w.Flush(); err != nil {
					return zeroManifest, err
				}
			}
			return w.Manifest(), nil
		}
	}

	var pendingTotal uint64
	for _, pr := range pendingRanges {
		pendingTotal += pr.End - pr.Start
	}
	if opts.Progress != nil {
		opts.Progress.SetTotal(pendingTotal)
	}

	// Split pending ranges across workers, aligned to blockSize.
	workers := opts.Workers
	var shards []pack.ByteRange
	for _, pr := range pendingRanges {
		span := pr.End - pr.Start
		subWorkers := workers
		if uint64(subWorkers)*align > span {
			subWorkers = 1
		}
		perWorker := (span / uint64(subWorkers) / align) * align
		if perWorker == 0 {
			perWorker = align
		}
		cur := pr.Start
		for i := 0; i < subWorkers && cur < pr.End; i++ {
			next := cur + perWorker
			if i == subWorkers-1 || next > pr.End {
				next = pr.End
			}
			shards = append(shards, pack.ByteRange{Start: cur, End: next})
			cur = next
		}
	}

	ckptBytes := opts.CheckpointBytes
	if ckptBytes == 0 {
		ckptBytes = 64 * 1024 * 1024 // 64MB default checkpoint interval
	}

	isRegularFile := false
	if fi, stErr := f.Stat(); stErr == nil && fi.Mode().IsRegular() {
		isRegularFile = true
	}

	ctx := &scanContext{
		file:            f,
		isRegularFile:   isRegularFile,
		devSize:         devSize,
		writer:          w,
		targetUUID:      targetUUID,
		blockSize:       blockSize,
		dirBlockSize:    dirBlockSize,
		inodeSize:       inodeSize,
		hasFType:        hasFType,
		allowTier2:      opts.AllowTier2,
		parseUnused:     opts.ParseUnused,
		checkpointBytes: ckptBytes,
		prog:            opts.Progress,
	}
	ctx.maxIno.Store(maxIno)

	var wg sync.WaitGroup
	errCh := make(chan error, len(shards))

	for _, sh := range shards {
		wg.Add(1)
		go func(r pack.ByteRange) {
			defer wg.Done()
			if err := ctx.scanRange(r); err != nil {
				errCh <- err
				return
			}
		}(sh)
	}
	wg.Wait()
	close(errCh)

	var scanErrs []error
	for e := range errCh {
		scanErrs = append(scanErrs, e)
	}
	if len(scanErrs) > 0 {
		return zeroManifest, errors.Join(scanErrs...)
	}

	// If all old primary/backup superblocks were wiped (e.g. modern mkfs.xfs),
	// solve exact (AGBlocks, AGBlkLog) mathematically from v5 inode (di_ino, absOff) samples.
	if w.Manifest().AGBlocks == 0 {
		if agBlocks, agBlkLog, ok := ctx.solveAGGeometry(); ok {
			w.SetInferredAGGeometry(agBlocks, agBlkLog)
		}
	}

	// Optional: scan internal XFS v5 Journal to salvage Shortform directories (XFS_ILOG_DDATA)
	// and historical regular file extents (XFS_ILOG_DEXT) prior to unlink truncation.
	// Skipped on -resume if JournalScanned is already true so journal records are never duplicated.
	if opts.ScanJournal && !w.Manifest().JournalScanned && sb != nil && sb.LogBlocks > 0 && sb.EffectiveMetaUUID() == targetUUID {
		logOff := sb.FSBToByteOffset(sb.LogStart)
		logSize := uint64(sb.LogBlocks) * uint64(sb.BlockSize)
		if err := scanJournalIntoPack(f, logOff, logSize, sb.EffectiveLogSectSize(), sb.BlockSize, sb.UUID, targetUUID, hasFType, w); err != nil {
			return zeroManifest, fmt.Errorf("scan journal: %w", err)
		}
		w.MarkJournalScanned()
	}

	if err := w.Flush(); err != nil {
		return zeroManifest, err
	}
	return w.Manifest(), nil
}

type inoSample struct {
	ino    uint64
	absOff uint64
}

type scanContext struct {
	file            *os.File
	isRegularFile   bool
	seekMu          sync.Mutex
	devSize         uint64
	writer          *pack.Writer
	targetUUID      xfsv5.UUID
	blockSize       uint32
	dirBlockSize    uint32
	inodeSize       uint16
	hasFType        bool
	maxIno          atomic.Uint64
	allowTier2      bool
	parseUnused     bool
	checkpointBytes uint64
	prog            *progress.Reporter
	geomWarnOnce    sync.Once

	sampleMu sync.Mutex
	samples  []inoSample
}

func (c *scanContext) recordSample(ino, absOff uint64) {
	c.sampleMu.Lock()
	if len(c.samples) < 256 {
		c.samples = append(c.samples, inoSample{ino: ino, absOff: absOff})
	}
	c.sampleMu.Unlock()
}

// solveAGGeometry solves exact (AGBlocks, AGBlkLog) from v5 inode (di_ino, absOff) pairs.
func (c *scanContext) solveAGGeometry() (uint32, uint8, bool) {
	if len(c.samples) == 0 || c.blockSize == 0 || c.inodeSize == 0 {
		return 0, 0, false
	}
	inoPerBlk := uint64(c.blockSize) / uint64(c.inodeSize)
	if inoPerBlk == 0 {
		return 0, 0, false
	}
	var inoPerBlkLog uint
	for (uint64(1) << inoPerBlkLog) < inoPerBlk {
		inoPerBlkLog++
	}

	for agBlkLog := uint8(10); agBlkLog <= 31; agBlkLog++ {
		mask := (uint64(1) << agBlkLog) - 1
		minAG := uint64(1) << (agBlkLog - 1)
		maxAG := uint64(1) << agBlkLog

		var candAGBlocks uint64
		valid := true
		usedNonZeroAG := false

		for _, s := range c.samples {
			inoBlk := s.ino >> inoPerBlkLog
			absBlk := s.absOff / uint64(c.blockSize)
			k := inoBlk >> agBlkLog
			agBlk := inoBlk & mask

			if k == 0 {
				if absBlk != agBlk {
					valid = false
					break
				}
				continue
			}
			if absBlk < agBlk || (absBlk-agBlk)%k != 0 {
				valid = false
				break
			}
			agBlocks := (absBlk - agBlk) / k
			if agBlocks <= minAG || agBlocks > maxAG {
				valid = false
				break
			}
			if candAGBlocks == 0 {
				candAGBlocks = agBlocks
			} else if candAGBlocks != agBlocks {
				valid = false
				break
			}
			usedNonZeroAG = true
		}

		if valid && usedNonZeroAG && candAGBlocks > 0 {
			return uint32(candAGBlocks), agBlkLog, true
		}
	}
	return 0, 0, false
}

func (c *scanContext) scanRange(r pack.ByteRange) error {
	const chunkSize uint64 = 4 * 1024 * 1024 // 4MB sequential read window
	blkStep := uint64(c.blockSize)           // Dir blocks are only guaranteed to be fs-block aligned (e.g. 1024B)
	dirBlk := uint64(c.dirBlockSize)
	inoSz := uint64(c.inodeSize)

	// Boundary overlap >= 64KB (per SPEC) to avoid truncating any cross-boundary dir block
	overlap := uint64(64 * 1024)
	if dirBlk > overlap {
		overlap = dirBlk
	}

	buf := make([]byte, chunkSize+overlap)
	ckptStart := r.Start
	var sinceCkpt uint64

	for off := r.Start; off < r.End; {
		// On sparse regular image files, skip unallocated zero holes via Linux SEEK_DATA (whence=3).
		if c.isRegularFile {
			if nextData, ok := c.nextDataOffset(off, r.End, blkStep); ok && nextData > off {
				if nextData >= r.End {
					c.prog.AddDone(r.End - off)
					c.writer.RecordRange(pack.ByteRange{Start: ckptStart, End: r.End})
					_ = c.writer.Flush()
					break
				}
				c.prog.AddDone(nextData - off)
				off = nextData
				continue
			}
		}

		want := chunkSize
		if off+want > r.End {
			want = r.End - off
		}
		readLen := want
		if off+readLen < c.devSize {
			extra := overlap
			if off+readLen+extra > c.devSize {
				extra = c.devSize - (off + readLen)
			}
			readLen += extra
		}

		n, err := c.file.ReadAt(buf[:readLen], int64(off))
		if err != nil && err != io.EOF {
			return fmt.Errorf("read at %d: %w", off, err)
		}
		if c.prog != nil && n > 0 {
			c.prog.AddRead(uint64(n))
		}
		if uint64(n) < want {
			want = uint64(n)
		}

		// 1. Scan directory blocks (XDB3 / XDD3), backup superblocks (XFSB), and standalone BMA3 extent leaf blocks
		for rel := uint64(0); rel < want && rel+blkStep <= uint64(n); rel += blkStep {
			magic := binary.BigEndian.Uint32(buf[rel : rel+4])
			if magic == xfsv5.SuperblockMagic && rel+dirBlk <= uint64(n) {
				blk := buf[rel : rel+dirBlk]
				if backupSB, err := xfsv5.ParseSuperblock(blk); err == nil && backupSB.CRCValid && backupSB.EffectiveMetaUUID() == c.targetUUID {
					c.writer.UpdateGeometry(backupSB)
					c.maxIno.Store(backupSB.MaxIno())
					if backupSB.BlockSize != c.blockSize || backupSB.DirBlockSize() != c.dirBlockSize || backupSB.InodeSize != c.inodeSize {
						c.geomWarnOnce.Do(func() {
							fmt.Fprintf(os.Stderr, "\nWARNING: backup superblock geometry differs from scan parameters "+
								"(backup: block=%d dir_bsize=%d inode=%d; active scan: block=%d dir_bsize=%d inode=%d).\n"+
								"         Recommend re-scanning with: -block-size %d -dir-bsize %d -inode-size %d\n",
								backupSB.BlockSize, backupSB.DirBlockSize(), backupSB.InodeSize,
								c.blockSize, c.dirBlockSize, c.inodeSize,
								backupSB.BlockSize, backupSB.DirBlockSize(), backupSB.InodeSize)
						})
					}
				}
				continue
			}
			// Standalone BMA3 leaf block (level==0): salvages fragmented large files even when their dinode was completely zeroed!
			if magic == xfsv5.BMBT3Magic {
				absOff := off + rel
				fsBlk := buf[rel : rel+blkStep]
				if ownerIno, exts, ok := xfsv5.ParseBMBT3LeafBlock(fsBlk, absOff/512, c.targetUUID); ok {
					var maxEndBlk uint64
					for _, e := range exts {
						if end := e.StartOff + uint64(e.BlockCount); end > maxEndBlk {
							maxEndBlk = end
						}
					}
					if err := c.writer.WriteJournalExt(pack.JournalExtRec{
						Ino:     ownerIno,
						Size:    maxEndBlk * uint64(c.blockSize),
						LSN:     0,
						Mode:    xfsv5.ModeReg | 0644,
						Extents: exts,
					}); err != nil {
						return err
					}
					// Emit synthetic deleted InodeRec so Stage 3 Join still matches even if the real dinode was zeroed on disk.
					// If an active dinode exists, dedupInodes automatically prefers Mode != 0.
					if err := c.writer.WriteInode(pack.InodeRec{
						Ino:    ownerIno,
						Mode:   0,
						Size:   0,
						Format: xfsv5.DinodeFmtBTree,
					}); err != nil {
						return err
					}
				}
				continue
			}
			if (magic != xfsv5.Dir3BlockMagic && magic != xfsv5.Dir3DataMagic) || rel+dirBlk > uint64(n) {
				continue
			}
			blk := buf[rel : rel+dirBlk]
			// Fast filter: UUID match + physical blkno match
			if !bytes.Equal(blk[24:40], c.targetUUID[:]) {
				continue
			}
			absOff := off + rel
			blkno := binary.BigEndian.Uint64(blk[8:16])
			if blkno != absOff/512 {
				continue
			}

			db, err := xfsv5.ParseDir3Block(blk, c.hasFType, c.parseUnused)
			if err != nil {
				continue
			}
			if !db.CRCValid && !c.allowTier2 {
				continue
			}

			baseFlags := uint8(0)
			baseTier := pack.Tier1Certain
			if !db.CRCValid {
				baseFlags |= pack.EdgeFlagBadCRC
				baseTier = pack.Tier2Inferred
			}

			// Emit unnamed ".." parent edge to link orphaned subtrees; if DotDotIno==0 (e.g. non-zero leaf block
			// of a multi-block XDD3 directory containing only files), still register db.Owner as a known 64-bit dir node.
			if db.Owner != 0 && db.DotDotIno != 0 && db.DotDotIno != db.Owner {
				if err := c.writer.WriteDirEdge(pack.DirEdgeRec{
					ParentIno: db.DotDotIno,
					DirIno:    db.Owner,
					Flags:     baseFlags | pack.EdgeFlagDotDot,
					Tier:      baseTier,
				}); err != nil {
					return err
				}
			} else if db.Owner != 0 {
				if err := c.writer.WriteDirEdge(pack.DirEdgeRec{
					ParentIno: 0,
					DirIno:    db.Owner,
					Flags:     baseFlags | pack.EdgeFlagDotDot,
					Tier:      baseTier,
				}); err != nil {
					return err
				}
			}

			curMaxIno := c.maxIno.Load()
			// Emit child directory & file edges
			for _, e := range db.Entries {
				flags := baseFlags
				tier := baseTier
				if e.IsDeleted {
					flags |= pack.EdgeFlagDeleted
					if curMaxIno > 0 && curMaxIno <= (1<<32) {
						// High 32 bits are deterministically 0 -> Tier 1
					} else {
						// Always persist >32-bit 0xffff deleted entries so Stage 2/3 can resolve
						// unique low-32 matches as Tier 1 (SPEC §4) and multi-candidate matches as Tier 2.
						tier = pack.Tier2Inferred
					}
				}
				if e.FType == xfsv5.FTypeDir {
					if err := c.writer.WriteDirEdge(pack.DirEdgeRec{
						ParentIno: db.Owner,
						DirIno:    e.Ino,
						Flags:     flags,
						Tier:      tier,
						Name:      e.Name,
					}); err != nil {
						return err
					}
				} else {
					if err := c.writer.WriteFileEdge(pack.FileEdgeRec{
						FileIno: e.Ino,
						DirIno:  db.Owner,
						FType:   e.FType,
						Flags:   flags,
						Tier:    tier,
						Name:    e.Name,
					}); err != nil {
						return err
					}
				}
			}
		}

		// 2. Scan v5 Dinodes ("IN", version=3) at inodeSize alignment
		for rel := uint64(0); rel < want && rel+inoSz <= uint64(n); rel += inoSz {
			ibuf := buf[rel : rel+inoSz]
			if ibuf[0] != 'I' || ibuf[1] != 'N' || ibuf[4] != xfsv5.DinodeVersionV5 {
				continue
			}
			// Fast filter: check 16-byte di_uuid before computing CRC32C
			if !bytes.Equal(ibuf[160:176], c.targetUUID[:]) {
				continue
			}

			d, err := xfsv5.ParseDinode(ibuf)
			if err != nil || !d.CRCValid || d.Ino == 0 {
				continue
			}

			absOff := off + rel
			c.recordSample(d.Ino, absOff)
			c.prog.AddItems(1)
			var inoFlags uint8
			if d.IsDeleted() && (d.Format == xfsv5.DinodeFmtExtents || d.Format == xfsv5.DinodeFmtBTree) && len(ibuf) >= xfsv5.DinodeV5HdrSize+16 {
				if binary.BigEndian.Uint64(ibuf[xfsv5.DinodeV5HdrSize:xfsv5.DinodeV5HdrSize+8]) != 0 ||
					binary.BigEndian.Uint64(ibuf[xfsv5.DinodeV5HdrSize+8:xfsv5.DinodeV5HdrSize+16]) != 0 {
					inoFlags |= pack.InodeFlagHasResidualFork
				}
			}
			if err := c.writer.WriteInode(pack.InodeRec{
				Ino:        d.Ino,
				DiskOffset: absOff,
				Size:       d.Size,
				CTimeSec:   d.CTimeSec,
				MTimeSec:   d.MTimeSec,
				UID:        d.UID,
				GID:        d.GID,
				Gen:        d.Gen,
				Mode:       d.Mode,
				Format:     d.Format,
				Flags:      inoFlags,
			}); err != nil {
				return err
			}

			// If Shortform directory, immediately emit parent ".." and child edges
			if d.IsDir() && d.Format == xfsv5.DinodeFmtLocal {
				sf, err := xfsv5.ParseShortformDir(ibuf, d, c.hasFType)
				if err != nil {
					continue
				}
				if sf.ParentIno != 0 && sf.ParentIno != d.Ino {
					if err := c.writer.WriteDirEdge(pack.DirEdgeRec{
						ParentIno: sf.ParentIno,
						DirIno:    d.Ino,
						Flags:     pack.EdgeFlagDotDot,
						Tier:      pack.Tier1Certain,
					}); err != nil {
						return err
					}
				}
				for _, e := range sf.Entries {
					if e.FType == xfsv5.FTypeDir {
						if err := c.writer.WriteDirEdge(pack.DirEdgeRec{
							ParentIno: d.Ino,
							DirIno:    e.Ino,
							Tier:      pack.Tier1Certain,
							Name:      e.Name,
						}); err != nil {
							return err
						}
					} else {
						if err := c.writer.WriteFileEdge(pack.FileEdgeRec{
							FileIno: e.Ino,
							DirIno:  d.Ino,
							FType:   e.FType,
							Tier:    pack.Tier1Certain,
							Name:    e.Name,
						}); err != nil {
							return err
						}
					}
				}
			}
		}

		// Periodic checkpoint commit
		c.prog.AddDone(want)
		chunkEnd := off + want
		sinceCkpt += want
		if sinceCkpt >= c.checkpointBytes || chunkEnd >= r.End {
			c.writer.RecordRange(pack.ByteRange{Start: ckptStart, End: chunkEnd})
			if err := c.writer.Flush(); err != nil {
				return err
			}
			ckptStart = chunkEnd
			sinceCkpt = 0
		}
		off += chunkSize
	}
	return nil
}

// DiscoverUUIDs scans the device (or a prefix up to maxBytes if > 0) to list all XFS v5 UUIDs found.
// Steps at 512B alignment so small-block filesystems (e.g. -b size=1024) are never missed.
func DiscoverUUIDs(devicePath string, maxBytes uint64) (map[string]uint64, error) {
	f, err := os.Open(devicePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	devSize, err := deviceByteSize(f)
	if err != nil {
		return nil, err
	}
	limit := devSize
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}

	counts := make(map[string]uint64)
	const chunkSize uint64 = 4 * 1024 * 1024
	const overlap uint64 = 65536
	buf := make([]byte, chunkSize+overlap)

	for off := uint64(0); off < limit; off += chunkSize {
		want := chunkSize
		if off+want > limit {
			want = limit - off
		}
		readLen := want
		if off+readLen < devSize {
			extra := overlap
			if off+readLen+extra > devSize {
				extra = devSize - (off + readLen)
			}
			readLen += extra
		}
		n, err := f.ReadAt(buf[:readLen], int64(off))
		if err != nil && err != io.EOF {
			return nil, err
		}
		if uint64(n) < want {
			want = uint64(n)
		}
		for rel := uint64(0); rel < want; rel += 512 {
			// Check primary/backup XFS v5 superblock ("XFSB")
			if rel+4096 <= uint64(n) && binary.BigEndian.Uint32(buf[rel:rel+4]) == xfsv5.SuperblockMagic {
				if sb, err := xfsv5.ParseSuperblock(buf[rel : rel+4096]); err == nil && sb.CRCValid {
					counts[sb.EffectiveMetaUUID().String()]++
					continue
				}
			}
			// Check Dir3 blocks across all valid XFS naming block sizes (4096..65536, 1024, 2048)
			if rel+1024 <= uint64(n) {
				magic := binary.BigEndian.Uint32(buf[rel : rel+4])
				if magic == xfsv5.Dir3BlockMagic || magic == xfsv5.Dir3DataMagic {
					blkno := binary.BigEndian.Uint64(buf[rel+8 : rel+16])
					if blkno == (off+rel)/512 {
						for _, dsz := range []uint64{4096, 8192, 16384, 32768, 65536, 1024, 2048} {
							if rel+dsz <= uint64(n) && xfsv5.VerifyCRC32C(buf[rel:rel+dsz], xfsv5.Dir3CRCOffset) {
								var u xfsv5.UUID
								copy(u[:], buf[rel+24:rel+40])
								counts[u.String()]++
								break
							}
						}
					}
				}
			}
			// Check v5 Dinodes across all standard inode sizes (512, 1024, 2048)
			if rel+512 <= uint64(n) && buf[rel] == 'I' && buf[rel+1] == 'N' && buf[rel+4] == xfsv5.DinodeVersionV5 {
				for _, inoSz := range []uint64{512, 1024, 2048} {
					if rel+inoSz <= uint64(n) && xfsv5.VerifyCRC32C(buf[rel:rel+inoSz], xfsv5.DinodeCRCOffset) {
						var u xfsv5.UUID
						copy(u[:], buf[rel+160:rel+176])
						counts[u.String()]++
						break
					}
				}
			}
		}
	}
	return counts, nil
}

func deviceByteSize(f *os.File) (uint64, error) {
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

// nextDataOffset uses Linux SEEK_DATA (whence=3) on sparse regular files to skip zero holes.
// Only treats syscall.ENXIO as "no more data before EOF"; any other error (e.g. EINVAL/EOPNOTSUPP
// on filesystems without SEEK_DATA support) falls back safely to sequential reading.
func (c *scanContext) nextDataOffset(off, limit, align uint64) (uint64, bool) {
	const seekData = 3
	c.seekMu.Lock()
	next, err := c.file.Seek(int64(off), seekData)
	c.seekMu.Unlock()
	if err != nil {
		if errors.Is(err, syscall.ENXIO) {
			return limit, true
		}
		return off, false
	}
	if uint64(next) <= off {
		return off, false
	}
	aligned := (uint64(next) / align) * align
	if aligned <= off {
		return off, false
	}
	return aligned, true
}
