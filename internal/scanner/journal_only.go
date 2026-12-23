// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package scanner

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"

	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/xfsv5"
)

// runJournalOnlyScan implements sub-second online recovery for recent accidental deletions on a mounted
// (or unmounted) XFS v5 volume without scanning AG inobts or data regions:
//  1. Drops stale block-device page cache via POSIX_FADV_DONTNEED.
//  2. Scans only the internal XFS v5 Journal (DDATA, DEXT, EFI, Dir3 blocks) and fetches on-disk
//     inodes for any referenced file inos so Stage 3 Join & Residual Data Fork salvage work seamlessly.
//  3. If opts.TargetDir is specified (e.g. "/tree/bigdir"), walks from RootIno to that directory on disk,
//     records the full parent path, parses all active and 0xffff deleted entries in that directory,
//     and reads the on-disk dinodes of those entries directly.
func runJournalOnlyScan(f *os.File, sb *xfsv5.Superblock, devSize uint64, opts Options) (pack.Manifest, error) {
	var zeroManifest pack.Manifest
	if opts.RangeStart != 0 || opts.RangeEnd != 0 {
		return zeroManifest, fmt.Errorf("-journal-only cannot be combined with -range")
	}
	if opts.Resume {
		return zeroManifest, fmt.Errorf("-journal-only cannot be combined with -resume")
	}
	if opts.FastMode {
		return zeroManifest, fmt.Errorf("-journal-only and -fast are mutually exclusive")
	}

	targetUUID := sb.EffectiveMetaUUID()
	if opts.TargetUUID != nil && *opts.TargetUUID != targetUUID {
		return zeroManifest, fmt.Errorf("-journal-only requires intact primary superblock matching target UUID")
	}

	numBuckets := opts.NumBuckets
	if numBuckets <= 0 {
		numBuckets = pack.DefaultBuckets
	}

	manifest := pack.Manifest{
		ScanMode:     "journal-only",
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

	w, err := pack.OpenOrCreateWriter(opts.OutputDir, manifest, false)
	if err != nil {
		return zeroManifest, err
	}
	defer w.Close()
	if opts.Progress != nil {
		w.SetWriteObserver(opts.Progress.AddWrite)
	}

	logSize := uint64(sb.LogBlocks) * uint64(sb.BlockSize)
	if opts.Progress != nil {
		opts.Progress.SetTotal(logSize)
	}

	// Advise kernel to drop stale cached pages on the block device before reading live journal/metadata
	fadviseDontNeed(f, 0, 0)

	hasFType := sb.HasFType()
	maxIno := sb.MaxIno()
	inodeBuf := make([]byte, sb.InodeSize)
	seenInos := make(map[uint64]struct{})

	// Helper to fetch an on-disk dinode by its 64-bit inode number and write it to the pack
	fetchAndWriteInode := func(ino uint64) bool {
		if ino == 0 {
			return false
		}
		if _, dup := seenInos[ino]; dup {
			return true
		}
		seenInos[ino] = struct{}{}

		off := sb.InoToByteOffset(ino)
		if off+uint64(sb.InodeSize) > devSize {
			return false
		}
		if _, err := f.ReadAt(inodeBuf, int64(off)); err != nil {
			return false
		}
		opts.Progress.AddRead(uint64(sb.InodeSize))
		if inodeBuf[0] != 'I' || inodeBuf[1] != 'N' || inodeBuf[4] != xfsv5.DinodeVersionV5 {
			return false
		}
		if !bytes.Equal(inodeBuf[160:176], targetUUID[:]) {
			return false
		}
		d, err := xfsv5.ParseDinode(inodeBuf)
		if err != nil || !d.CRCValid || d.Ino != ino {
			return false
		}
		var inoFlags uint8
		if d.IsDeleted() && (d.Format == xfsv5.DinodeFmtExtents || d.Format == xfsv5.DinodeFmtBTree) && len(inodeBuf) >= xfsv5.DinodeV5HdrSize+16 {
			if binary.BigEndian.Uint64(inodeBuf[xfsv5.DinodeV5HdrSize:xfsv5.DinodeV5HdrSize+8]) != 0 ||
				binary.BigEndian.Uint64(inodeBuf[xfsv5.DinodeV5HdrSize+8:xfsv5.DinodeV5HdrSize+16]) != 0 {
				inoFlags |= pack.InodeFlagHasResidualFork
			}
		}
		opts.Progress.AddItems(1)
		_ = w.WriteInode(pack.InodeRec{
			Ino:        d.Ino,
			DiskOffset: off,
			Size:       d.Size,
			CTimeSec:   d.CTimeSec,
			MTimeSec:   d.MTimeSec,
			UID:        d.UID,
			GID:        d.GID,
			Gen:        d.Gen,
			Mode:       d.Mode,
			Format:     d.Format,
			Flags:      inoFlags,
		})
		return true
	}

	// 1. Optional targeted parent directory salvage (-dir /path/to/parent)
	if opts.TargetDir != "" {
		if err := salvageTargetDir(f, sb, devSize, targetUUID, opts.TargetDir, opts.ParseUnused, opts.AllowTier2, w, fetchAndWriteInode, opts.Progress); err != nil {
			return zeroManifest, fmt.Errorf("salvage -dir %q: %w", opts.TargetDir, err)
		}
	}

	// 2. Scan internal XFS v5 Journal sequentially first (live progress bar), collecting referenced inos,
	// then fetch their on-disk dinodes sorted by physical DiskOffset in coalesced 32KB chunks.
	var pendingInos []uint64
	queueInode := func(ino uint64) {
		if ino == 0 {
			return
		}
		if _, dup := seenInos[ino]; dup {
			return
		}
		seenInos[ino] = struct{}{}
		pendingInos = append(pendingInos, ino)
	}
	var syntheticFallbacks []xfsv5.JournalFileSnapshot

	if sb.LogBlocks > 0 {
		logOff := sb.FSBToByteOffset(sb.LogStart)
		if err := xfsv5.ScanJournalWithProgress(f, logOff, logSize, sb.EffectiveLogSectSize(), sb.UUID, targetUUID, hasFType,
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
						queueInode(e.Ino)
					}
				}
				return nil
			},
			func(fSnap xfsv5.JournalFileSnapshot) error {
				sz := fSnap.Size
				lsn := fSnap.LSN
				if fSnap.FromEFI {
					var totalBlks uint64
					for _, e := range fSnap.Extents {
						totalBlks += uint64(e.BlockCount)
					}
					sz = totalBlks * uint64(sb.BlockSize)
					lsn = 0
				}
				queueInode(fSnap.Ino)
				syntheticFallbacks = append(syntheticFallbacks, fSnap)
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
			func(delta uint64) {
				opts.Progress.AddRead(delta)
				opts.Progress.AddDone(delta)
			},
		); err != nil {
			return zeroManifest, fmt.Errorf("scan journal: %w", err)
		}
		w.MarkJournalScanned()
	}

	// Batch-fetch queued on-disk inodes sorted by physical disk offset (coalescing nearby inodes into 32KB chunk reads)
	fetchedOK := make(map[uint64]struct{}, len(pendingInos))
	if len(pendingInos) > 0 {
		type inoOff struct {
			ino uint64
			off uint64
		}
		batch := make([]inoOff, 0, len(pendingInos))
		for _, ino := range pendingInos {
			off := sb.InoToByteOffset(ino)
			if off+uint64(sb.InodeSize) <= devSize {
				batch = append(batch, inoOff{ino: ino, off: off})
			}
		}
		slices.SortFunc(batch, func(a, b inoOff) int {
			if a.off < b.off {
				return -1
			}
			if a.off > b.off {
				return 1
			}
			return 0
		})
		const chunkBytes = 32 * 1024
		chunkBuf := make([]byte, chunkBytes)
		var cachedStart, cachedEnd uint64
		inoSz := uint64(sb.InodeSize)
		for _, item := range batch {
			if item.off < cachedStart || item.off+inoSz > cachedEnd {
				readStart := (item.off / chunkBytes) * chunkBytes
				readLen := uint64(chunkBytes)
				if readStart+readLen > devSize {
					readLen = devSize - readStart
				}
				n, rerr := f.ReadAt(chunkBuf[:readLen], int64(readStart))
				if rerr != nil && n == 0 {
					continue
				}
				opts.Progress.AddRead(uint64(n))
				cachedStart = readStart
				cachedEnd = readStart + uint64(n)
				if item.off+inoSz > cachedEnd {
					continue
				}
			}
			ib := chunkBuf[item.off-cachedStart : item.off-cachedStart+inoSz]
			if ib[0] != 'I' || ib[1] != 'N' || ib[4] != xfsv5.DinodeVersionV5 {
				continue
			}
			if !bytes.Equal(ib[160:176], targetUUID[:]) {
				continue
			}
			d, err := xfsv5.ParseDinode(ib)
			if err != nil || !d.CRCValid || d.Ino != item.ino {
				continue
			}
			var inoFlags uint8
			if d.IsDeleted() && (d.Format == xfsv5.DinodeFmtExtents || d.Format == xfsv5.DinodeFmtBTree) && len(ib) >= xfsv5.DinodeV5HdrSize+16 {
				if binary.BigEndian.Uint64(ib[xfsv5.DinodeV5HdrSize:xfsv5.DinodeV5HdrSize+8]) != 0 ||
					binary.BigEndian.Uint64(ib[xfsv5.DinodeV5HdrSize+8:xfsv5.DinodeV5HdrSize+16]) != 0 {
					inoFlags |= pack.InodeFlagHasResidualFork
				}
			}
			opts.Progress.AddItems(1)
			fetchedOK[d.Ino] = struct{}{}
			_ = w.WriteInode(pack.InodeRec{
				Ino:        d.Ino,
				DiskOffset: item.off,
				Size:       d.Size,
				CTimeSec:   d.CTimeSec,
				MTimeSec:   d.MTimeSec,
				UID:        d.UID,
				GID:        d.GID,
				Gen:        d.Gen,
				Mode:       d.Mode,
				Format:     d.Format,
				Flags:      inoFlags,
			})
		}
	}
	for _, fSnap := range syntheticFallbacks {
		if _, ok := fetchedOK[fSnap.Ino]; !ok {
			fetchedOK[fSnap.Ino] = struct{}{}
			_ = w.WriteInode(pack.InodeRec{
				Ino:        fSnap.Ino,
				DiskOffset: sb.InoToByteOffset(fSnap.Ino),
				Size:       0,
				MTimeSec:   fSnap.MTimeSec,
				UID:        fSnap.UID,
				GID:        fSnap.GID,
				Mode:       0,
				Format:     xfsv5.DinodeFmtExtents,
			})
		}
	}

	_ = maxIno
	if err := w.Flush(); err != nil {
		return zeroManifest, err
	}
	return w.Manifest(), nil
}

// salvageTargetDir walks on-disk XFS v5 directories from RootIno along relPath (e.g. "/tree/bigdir"),
// emits parent chain DirEdges, then extracts all active and 0xffff unused entries in the target directory
// and directly fetches their on-disk dinodes (including deleted inodes with residual data fork extents).
func salvageTargetDir(
	f *os.File,
	sb *xfsv5.Superblock,
	devSize uint64,
	targetUUID xfsv5.UUID,
	dirPath string,
	parseUnused bool,
	allowTier2 bool,
	w *pack.Writer,
	fetchAndWriteInode func(uint64) bool,
	prog interface{ AddRead(uint64) },
) error {
	clean := strings.Trim(strings.TrimSpace(dirPath), "/")
	var parts []string
	if clean != "" {
		parts = strings.Split(clean, "/")
	}

	curIno := sb.RootIno
	hasFType := sb.HasFType()
	inodeBuf := make([]byte, sb.InodeSize)
	dirBlkBuf := make([]byte, sb.DirBlockSize())
	dirLeafStart := (uint64(1) << 35) / uint64(sb.BlockSize)

	readDirEntries := func(dirIno uint64, includeUnused bool) (xfsv5.Dinode, []xfsv5.DirEntry, error) {
		var d xfsv5.Dinode
		off := sb.InoToByteOffset(dirIno)
		if off+uint64(sb.InodeSize) > devSize {
			return d, nil, fmt.Errorf("dir inode %d offset out of bounds", dirIno)
		}
		if _, err := f.ReadAt(inodeBuf, int64(off)); err != nil {
			return d, nil, err
		}
		if prog != nil {
			prog.AddRead(uint64(sb.InodeSize))
		}
		d, err := xfsv5.ParseDinode(inodeBuf)
		if err != nil || !d.IsDir() {
			return d, nil, fmt.Errorf("inode %d is not an active directory", dirIno)
		}

		if d.Format == xfsv5.DinodeFmtLocal {
			sf, err := xfsv5.ParseShortformDir(inodeBuf, d, hasFType)
			if err != nil {
				return d, nil, err
			}
			return d, sf.Entries, nil
		}

		exts, err := xfsv5.ReadAllExtents(f, inodeBuf, d, sb.BlockSize, sb.FSBToByteOffset)
		if err != nil {
			return d, nil, err
		}
		var all []xfsv5.DirEntry
		blocksPerDirBlk := uint32(1 << sb.DirBlkLog)
		for _, ext := range exts {
			if ext.Unwritten || ext.StartOff >= dirLeafStart {
				continue
			}
			for b := uint32(0); b+blocksPerDirBlk <= ext.BlockCount; b += blocksPerDirBlk {
				dbOff := sb.FSBToByteOffset(ext.StartBlock + uint64(b))
				if _, err := f.ReadAt(dirBlkBuf, int64(dbOff)); err != nil {
					continue
				}
				if prog != nil {
					prog.AddRead(uint64(len(dirBlkBuf)))
				}
				db, err := xfsv5.ParseDir3Block(dirBlkBuf, hasFType, includeUnused)
				if err != nil {
					continue
				}
				all = append(all, db.Entries...)
			}
		}
		return d, all, nil
	}

	// Walk from RootIno down to target directory, recording the full parent chain
	for _, comp := range parts {
		_, entries, err := readDirEntries(curIno, false)
		if err != nil {
			return err
		}
		var nextIno uint64
		for _, e := range entries {
			if !e.IsDeleted && e.Name == comp {
				nextIno = e.Ino
				break
			}
		}
		if nextIno == 0 {
			return fmt.Errorf("path component %q not found under dir ino %d", comp, curIno)
		}
		if err := w.WriteDirEdge(pack.DirEdgeRec{
			ParentIno: curIno,
			DirIno:    nextIno,
			Tier:      pack.Tier1Certain,
			Name:      comp,
		}); err != nil {
			return err
		}
		fetchAndWriteInode(nextIno)
		curIno = nextIno
	}

	// Now extract ALL active + 0xffff deleted entries in the target directory
	_, entries, err := readDirEntries(curIno, parseUnused)
	if err != nil {
		return err
	}
	maxIno := sb.MaxIno()
	agShift := uint(sb.AGBlkLog) + uint(sb.InoPerBlockLog)
	dirAGHigh := (curIno >> agShift) << agShift

	for _, e := range entries {
		tier := pack.Tier1Certain
		var flags uint8
		edgeIno := e.Ino
		probeIno := e.Ino
		if e.IsDeleted {
			flags |= pack.EdgeFlagDeleted
			if maxIno > (1 << 32) {
				tier = pack.Tier2Inferred
				// Keep edge inode as low32 (matching full/-fast scan contract for Stage 2/3 matching),
				// and only use dirAGHigh|low32 to speculatively probe the on-disk inode in the same AG.
				edgeIno = uint64(uint32(e.Ino))
				probeIno = dirAGHigh | edgeIno
			}
		}
		if e.FType == xfsv5.FTypeDir {
			if err := w.WriteDirEdge(pack.DirEdgeRec{
				ParentIno: curIno,
				DirIno:    edgeIno,
				Flags:     flags,
				Tier:      tier,
				Name:      e.Name,
			}); err != nil {
				return err
			}
		} else {
			if err := w.WriteFileEdge(pack.FileEdgeRec{
				FileIno: edgeIno,
				DirIno:  curIno,
				FType:   e.FType,
				Flags:   flags,
				Tier:    tier,
				Name:    e.Name,
			}); err != nil {
				return err
			}
		}
		fetchAndWriteInode(probeIno)
	}
	return nil
}

// fadviseDontNeed hints Linux to drop cached pages for f so online reads see freshly flushed disk data.
func fadviseDontNeed(f *os.File, offset, length int64) {
	const posixFadvDontNeed = 4
	_, _, _ = syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), uintptr(offset), uintptr(length), posixFadvDontNeed, 0, 0)
}
