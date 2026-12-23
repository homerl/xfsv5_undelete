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
	"os"
	"sync"

	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/xfsv5"
)

const (
	agiMagic       uint32 = 0x58414749 // "XAGI"
	agiUUIDOffset         = 296        // xfs_agi_t.agi_uuid (16 bytes)
	agiCRCOffset          = 312        // xfs_agi_t.agi_crc (4 bytes, __be32 CRC32C)
	iab3Magic      uint32 = 0x49414233 // "IAB3" (v5 inobt B+tree block)
	iab3HdrSize           = 56
	iab3CRCOffset         = 52
	inodesPerChunk        = 64
)

// runFastScan implements targeted accelerated scanning for rm / rm -rf on an intact XFS v5 filesystem:
// Instead of reading 99.9% of regular file data blocks, it walks each AG's AGI -> inobt (IAB3) B+tree,
// reads only the 64-inode chunks, reads active directory data blocks (XDB3/XDD3) directly via their extents,
// and scans the internal XFS Journal.
func runFastScan(f *os.File, sb *xfsv5.Superblock, devSize uint64, opts Options) (pack.Manifest, error) {
	var zeroManifest pack.Manifest
	if opts.RangeStart != 0 || opts.RangeEnd != 0 {
		return zeroManifest, fmt.Errorf("-fast walks AG inobt structures and cannot be combined with -range; remove -range or omit -fast")
	}
	if opts.Resume {
		return zeroManifest, fmt.Errorf("-fast does not use range checkpoints and cannot be combined with -resume; use a new -out directory")
	}
	targetUUID := sb.EffectiveMetaUUID()
	if opts.TargetUUID != nil && *opts.TargetUUID != targetUUID {
		return zeroManifest, fmt.Errorf("fast mode requires intact primary superblock matching target UUID; for accidental mkfs use full scan without -fast")
	}

	numBuckets := opts.NumBuckets
	if numBuckets <= 0 {
		numBuckets = pack.DefaultBuckets
	}

	manifest := pack.Manifest{
		ScanMode:     "fast",
		UUID:         targetUUID.String(),
		Target:       opts.DevicePath,
		DeviceSize:   devSize,
		BlockSize:    sb.BlockSize,
		DirBlockSize: sb.DirBlockSize(),
		InodeSize:    sb.InodeSize,
		AGBlocks:     sb.AGBlocks,
		AGCount:      sb.AGCount,
		AGBlkLog:     sb.AGBlkLog,
		RootIno:      sb.RootIno,
		MaxIno:       sb.MaxIno(),
		NumBuckets:   numBuckets,
	}

	w, err := pack.OpenOrCreateWriter(opts.OutputDir, manifest, opts.Resume)
	if err != nil {
		return zeroManifest, err
	}
	defer w.Close()
	if opts.Progress != nil {
		w.SetWriteObserver(opts.Progress.AddWrite)
		opts.Progress.SetTotal(devSize)
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = 1
	}
	if uint32(workers) > sb.AGCount {
		workers = int(sb.AGCount)
	}

	agCh := make(chan uint32, sb.AGCount)
	for agNo := uint32(0); agNo < sb.AGCount; agNo++ {
		agCh <- agNo
	}
	close(agCh)

	hasFType := sb.HasFType()
	maxIno := sb.MaxIno()
	fsbToOff := sb.FSBToByteOffset
	dirLeafStart := (uint64(1) << 35) / uint64(sb.BlockSize)
	chunkBytes := inodesPerChunk * int(sb.InodeSize)

	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			blkBuf := make([]byte, sb.BlockSize)
			dirBlkBuf := make([]byte, sb.DirBlockSize())
			chunkBuf := make([]byte, chunkBytes)
			agiBuf := make([]byte, sb.SectSize)

			for agNo := range agCh {
				if err := scanSingleAGFast(f, sb, devSize, agNo, targetUUID, hasFType, maxIno, dirLeafStart, fsbToOff,
					blkBuf, dirBlkBuf, chunkBuf, agiBuf, opts, w); err != nil {
					errCh <- err
					return
				}
				opts.Progress.AddDone(uint64(sb.AGBlocks) * uint64(sb.BlockSize))
			}
		}()
	}
	wg.Wait()
	close(errCh)
	var fastErrs []error
	for e := range errCh {
		fastErrs = append(fastErrs, e)
	}
	if len(fastErrs) > 0 {
		return zeroManifest, errors.Join(fastErrs...)
	}

	// Scan internal XFS v5 Journal (essential for rm -rf Shortform directories & XFS_ILOG_DEXT extents)
	if opts.ScanJournal && sb.LogBlocks > 0 {
		logOff := sb.FSBToByteOffset(sb.LogStart)
		logSize := uint64(sb.LogBlocks) * uint64(sb.BlockSize)
		opts.Progress.AddRead(logSize)
		if err := scanJournalIntoPack(f, logOff, logSize, sb.EffectiveLogSectSize(), sb.BlockSize, sb.UUID, targetUUID, hasFType, w); err != nil {
			return zeroManifest, err
		}
		w.MarkJournalScanned()
	}

	// Note: intentionally do NOT call w.RecordRange(0, devSize) in fast mode,
	// so a subsequent full scan with -resume is not tricked into skipping the disk.
	if err := w.Flush(); err != nil {
		return zeroManifest, err
	}
	return w.Manifest(), nil
}

func scanSingleAGFast(
	f *os.File,
	sb *xfsv5.Superblock,
	devSize uint64,
	agNo uint32,
	targetUUID xfsv5.UUID,
	hasFType bool,
	maxIno uint64,
	dirLeafStart uint64,
	fsbToOff xfsv5.FSBConverter,
	blkBuf, dirBlkBuf, chunkBuf, agiBuf []byte,
	opts Options,
	w *pack.Writer,
) error {
	chunkBytes := len(chunkBuf)
	agBaseOff := uint64(agNo) * uint64(sb.AGBlocks) * uint64(sb.BlockSize)
	agiOff := agBaseOff + 2*uint64(sb.SectSize)
	if _, err := f.ReadAt(agiBuf, int64(agiOff)); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: fast scan skipped AG %d: read AGI failed: %v\n", agNo, err)
		return nil
	}
	if binary.BigEndian.Uint32(agiBuf[0:4]) != agiMagic {
		fmt.Fprintf(os.Stderr, "WARNING: fast scan skipped AG %d: invalid AGI magic 0x%08x\n", agNo, binary.BigEndian.Uint32(agiBuf[0:4]))
		return nil
	}
	if binary.BigEndian.Uint32(agiBuf[8:12]) != agNo {
		fmt.Fprintf(os.Stderr, "WARNING: fast scan skipped AG %d: AGI seqno=%d mismatch\n", agNo, binary.BigEndian.Uint32(agiBuf[8:12]))
		return nil
	}
	if len(agiBuf) >= agiCRCOffset+4 {
		if !bytes.Equal(agiBuf[agiUUIDOffset:agiUUIDOffset+16], targetUUID[:]) {
			fmt.Fprintf(os.Stderr, "WARNING: fast scan skipped AG %d: AGI uuid mismatch\n", agNo)
			return nil
		}
		if !xfsv5.VerifyCRC32C(agiBuf, agiCRCOffset) {
			fmt.Fprintf(os.Stderr, "WARNING: fast scan skipped AG %d: AGI CRC32C invalid\n", agNo)
			return nil
		}
	}
	rootBlk := binary.BigEndian.Uint32(agiBuf[20:24])
	level := binary.BigEndian.Uint32(agiBuf[24:28])
	if level == 0 || level > 8 || rootBlk >= sb.AGBlocks {
		fmt.Fprintf(os.Stderr, "WARNING: fast scan skipped AG %d: invalid inobt root=%d level=%d\n", agNo, rootBlk, level)
		return nil
	}

	var startInos []uint32
	if err := walkInobt(f, sb, agNo, rootBlk, int(level)-1, targetUUID, blkBuf, &startInos); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: fast scan AG %d inobt walk error: %v\n", agNo, err)
		return nil
	}

	for _, relStartIno := range startInos {
		globalStartIno := (uint64(agNo) << (uint(sb.AGBlkLog) + uint(sb.InoPerBlockLog))) | uint64(relStartIno)
		chunkOff := sb.InoToByteOffset(globalStartIno)
		if chunkOff+uint64(chunkBytes) > devSize {
			continue
		}
		if _, err := f.ReadAt(chunkBuf, int64(chunkOff)); err != nil {
			continue
		}
		opts.Progress.AddRead(uint64(chunkBytes))

		for idx := 0; idx < inodesPerChunk; idx++ {
			off := idx * int(sb.InodeSize)
			ibuf := chunkBuf[off : off+int(sb.InodeSize)]
			if ibuf[0] != 'I' || ibuf[1] != 'N' || ibuf[4] != xfsv5.DinodeVersionV5 {
				continue
			}
			if !bytes.Equal(ibuf[160:176], targetUUID[:]) {
				continue
			}
			d, err := xfsv5.ParseDinode(ibuf)
			if err != nil || !d.CRCValid || d.Ino == 0 {
				continue
			}

			absOff := chunkOff + uint64(off)
			opts.Progress.AddItems(1)
			var inoFlags uint8
			if d.IsDeleted() && (d.Format == xfsv5.DinodeFmtExtents || d.Format == xfsv5.DinodeFmtBTree) && len(ibuf) >= xfsv5.DinodeV5HdrSize+16 {
				if binary.BigEndian.Uint64(ibuf[xfsv5.DinodeV5HdrSize:xfsv5.DinodeV5HdrSize+8]) != 0 ||
					binary.BigEndian.Uint64(ibuf[xfsv5.DinodeV5HdrSize+8:xfsv5.DinodeV5HdrSize+16]) != 0 {
					inoFlags |= pack.InodeFlagHasResidualFork
				}
			}
			if err := w.WriteInode(pack.InodeRec{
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

			if !d.IsDir() {
				continue
			}

			if d.Format == xfsv5.DinodeFmtLocal {
				sf, err := xfsv5.ParseShortformDir(ibuf, d, hasFType)
				if err != nil {
					continue
				}
				if err := emitShortformEdges(w, d.Ino, sf); err != nil {
					return err
				}
				continue
			}

			if d.Format == xfsv5.DinodeFmtExtents || d.Format == xfsv5.DinodeFmtBTree {
				exts, err := xfsv5.ReadAllExtents(f, ibuf, d, sb.BlockSize, fsbToOff)
				if err != nil {
					continue
				}
				blocksPerDirBlk := uint32(1 << sb.DirBlkLog)
				for _, ext := range exts {
					if ext.Unwritten || ext.StartOff >= dirLeafStart {
						continue
					}
					for b := uint32(0); b+blocksPerDirBlk <= ext.BlockCount; b += blocksPerDirBlk {
						dbOff := fsbToOff(ext.StartBlock + uint64(b))
						if _, err := f.ReadAt(dirBlkBuf, int64(dbOff)); err != nil {
							continue
						}
						opts.Progress.AddRead(uint64(len(dirBlkBuf)))
						db, err := xfsv5.ParseDir3Block(dirBlkBuf, hasFType, opts.ParseUnused)
						if err != nil {
							continue
						}
						if !db.CRCValid && !opts.AllowTier2 {
							continue
						}
						if err := emitDir3Edges(w, db, maxIno, opts.AllowTier2); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}

func walkInobt(
	f *os.File,
	sb *xfsv5.Superblock,
	agNo uint32,
	agBlk uint32,
	expectLevel int,
	targetUUID xfsv5.UUID,
	blkBuf []byte,
	out *[]uint32,
) error {
	if expectLevel < 0 || agBlk >= sb.AGBlocks {
		return nil
	}
	byteOff := (uint64(agNo)*uint64(sb.AGBlocks) + uint64(agBlk)) * uint64(sb.BlockSize)
	if _, err := f.ReadAt(blkBuf, int64(byteOff)); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(blkBuf[0:4]) != iab3Magic {
		return fmt.Errorf("invalid IAB3 magic at ag=%d blk=%d", agNo, agBlk)
	}
	level := int(binary.BigEndian.Uint16(blkBuf[4:6]))
	numRecs := int(binary.BigEndian.Uint16(blkBuf[6:8]))
	if level != expectLevel || !bytes.Equal(blkBuf[32:48], targetUUID[:]) {
		return nil
	}
	if !xfsv5.VerifyCRC32C(blkBuf, iab3CRCOffset) {
		return nil
	}

	if level == 0 {
		maxRecs := (int(sb.BlockSize) - iab3HdrSize) / 16
		if numRecs > maxRecs {
			numRecs = maxRecs
		}
		for i := 0; i < numRecs; i++ {
			off := iab3HdrSize + i*16
			startIno := binary.BigEndian.Uint32(blkBuf[off : off+4])
			*out = append(*out, startIno)
		}
		return nil
	}

	maxRecs := (int(sb.BlockSize) - iab3HdrSize) / 8
	if numRecs > maxRecs {
		numRecs = maxRecs
	}
	ptrOff := iab3HdrSize + maxRecs*4
	children := make([]uint32, 0, numRecs)
	for i := 0; i < numRecs; i++ {
		off := ptrOff + i*4
		children = append(children, binary.BigEndian.Uint32(blkBuf[off:off+4]))
	}
	for _, childBlk := range children {
		if err := walkInobt(f, sb, agNo, childBlk, level-1, targetUUID, blkBuf, out); err != nil {
			continue
		}
	}
	return nil
}

func emitShortformEdges(w *pack.Writer, dirIno uint64, sf *xfsv5.ShortformDir) error {
	if sf.ParentIno != 0 && sf.ParentIno != dirIno {
		if err := w.WriteDirEdge(pack.DirEdgeRec{
			ParentIno: sf.ParentIno,
			DirIno:    dirIno,
			Flags:     pack.EdgeFlagDotDot,
			Tier:      pack.Tier1Certain,
		}); err != nil {
			return err
		}
	}
	for _, e := range sf.Entries {
		if e.FType == xfsv5.FTypeDir {
			if err := w.WriteDirEdge(pack.DirEdgeRec{
				ParentIno: dirIno,
				DirIno:    e.Ino,
				Tier:      pack.Tier1Certain,
				Name:      e.Name,
			}); err != nil {
				return err
			}
		} else {
			if err := w.WriteFileEdge(pack.FileEdgeRec{
				FileIno: e.Ino,
				DirIno:  dirIno,
				FType:   e.FType,
				Tier:    pack.Tier1Certain,
				Name:    e.Name,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func emitDir3Edges(w *pack.Writer, db *xfsv5.Dir3Block, maxIno uint64, allowTier2 bool) error {
	baseFlags := uint8(0)
	baseTier := pack.Tier1Certain
	if !db.CRCValid {
		baseFlags |= pack.EdgeFlagBadCRC
		baseTier = pack.Tier2Inferred
	}
	if db.Owner != 0 && db.DotDotIno != 0 && db.DotDotIno != db.Owner {
		if err := w.WriteDirEdge(pack.DirEdgeRec{
			ParentIno: db.DotDotIno,
			DirIno:    db.Owner,
			Flags:     baseFlags | pack.EdgeFlagDotDot,
			Tier:      baseTier,
		}); err != nil {
			return err
		}
	} else if db.Owner != 0 {
		if err := w.WriteDirEdge(pack.DirEdgeRec{
			ParentIno: 0,
			DirIno:    db.Owner,
			Flags:     baseFlags | pack.EdgeFlagDotDot,
			Tier:      baseTier,
		}); err != nil {
			return err
		}
	}
	for _, e := range db.Entries {
		flags := baseFlags
		tier := baseTier
		if e.IsDeleted {
			flags |= pack.EdgeFlagDeleted
			if maxIno > 0 && maxIno <= (1<<32) {
				// Deterministic high-32-bit zero
			} else {
				// Always persist >32-bit 0xffff deleted entries for Stage 2/3 Tier 1 unique / Tier 2 resolution
				tier = pack.Tier2Inferred
			}
		}
		if e.FType == xfsv5.FTypeDir {
			if err := w.WriteDirEdge(pack.DirEdgeRec{
				ParentIno: db.Owner,
				DirIno:    e.Ino,
				Flags:     flags,
				Tier:      tier,
				Name:      e.Name,
			}); err != nil {
				return err
			}
		} else {
			if err := w.WriteFileEdge(pack.FileEdgeRec{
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
	return nil
}

func scanJournalIntoPack(
	f *os.File,
	logOff uint64,
	logSize uint64,
	logSectSize uint64,
	blockSize uint32,
	sbUUID xfsv5.UUID,
	metaUUID xfsv5.UUID,
	hasFType bool,
	w *pack.Writer,
) error {
	return xfsv5.ScanJournalFull(f, logOff, logSize, logSectSize, sbUUID, metaUUID, hasFType,
		func(snap xfsv5.JournalDirSnapshot) error {
			if snap.DirIno != 0 && snap.ParentIno != 0 && snap.ParentIno != snap.DirIno {
				if err := w.WriteDirEdge(pack.DirEdgeRec{
					ParentIno: snap.ParentIno,
					DirIno:    snap.DirIno,
					Flags:     pack.EdgeFlagDotDot | pack.EdgeFlagJournal,
					Tier:      pack.Tier1Certain,
				}); err != nil {
					return err
				}
			}
			for _, e := range snap.Entries {
				if e.FType == xfsv5.FTypeDir {
					if err := w.WriteDirEdge(pack.DirEdgeRec{
						ParentIno: snap.DirIno,
						DirIno:    e.Ino,
						Flags:     pack.EdgeFlagJournal,
						Tier:      pack.Tier1Certain,
						Name:      e.Name,
					}); err != nil {
						return err
					}
				} else {
					if err := w.WriteFileEdge(pack.FileEdgeRec{
						FileIno: e.Ino,
						DirIno:  snap.DirIno,
						FType:   e.FType,
						Flags:   pack.EdgeFlagJournal,
						Tier:    pack.Tier1Certain,
						Name:    e.Name,
					}); err != nil {
						return err
					}
				}
			}
			return nil
		},
		func(fSnap xfsv5.JournalFileSnapshot) error {
			sz := fSnap.Size
			lsn := fSnap.LSN
			if fSnap.FromEFI {
				// EFI records lack exact tail byte size; compute block-aligned size and store with LSN=0
				// so exact XFS_ILOG_DEXT snapshots (LSN > 0) always take priority when present.
				var totalBlks uint64
				for _, e := range fSnap.Extents {
					totalBlks += uint64(e.BlockCount)
				}
				sz = totalBlks * uint64(blockSize)
				lsn = 0
			}
			return w.WriteJournalExt(pack.JournalExtRec{
				Ino:      fSnap.Ino,
				Size:     sz,
				LSN:      lsn,
				MTimeSec: fSnap.MTimeSec,
				UID:      fSnap.UID,
				GID:      fSnap.GID,
				Mode:     fSnap.Mode,
				Extents:  fSnap.Extents,
			})
		},
	)
}
