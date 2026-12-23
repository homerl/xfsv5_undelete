// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"

	"xfsv5_undelete/internal/graph"
	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/xfsv5"
)

const (
	spillFanout   = 16 // Sub-buckets per oversized bucket spill
	maxSpillDepth = 3  // Supports recursive splitting up to 16^3 = 4096x sub-shards
)

// processBucketWithSpill checks whether a single bucket's on-disk footprint exceeds the memory budget
// (memLimit / 4). If so, it automatically spills that bucket recursively into temporary sub-buckets
// on disk (defaulting to current working directory so tmpfs is never exhausted on 700TB volumes),
// processes each sub-bucket sequentially, flushes outputs immediately, and deletes sub-bucket files right away.
func processBucketWithSpill(
	bucket int,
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
	inoPath := filepath.Join(opts.PackDir, "inodes", fmt.Sprintf("b_%03d.bin", bucket))
	fePath := filepath.Join(opts.PackDir, "file_edges", fmt.Sprintf("b_%03d.bin", bucket))
	return processBucketFilesRecursive(
		inoPath, fePath, bucket, 0, uint64(m.NumBuckets),
		m, skel, devFile, tsvBuf, opts, importSet, chunkAffinityMap, journalExts,
		fsbToOff, inodeBuf, copyBuf, pendingDirs, agCounts, stats,
	)
}

func processBucketFilesRecursive(
	inoPath, fePath string,
	bucket int,
	depth int,
	hashDivisor uint64,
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
	memLimit := opts.MemLimitBytes
	if memLimit == 0 {
		memLimit = DefaultMemLimitBytes
	}
	spillThreshold := memLimit / 4

	var diskBytes uint64
	if fi, err := os.Stat(inoPath); err == nil {
		diskBytes += uint64(fi.Size())
	}
	if fi, err := os.Stat(fePath); err == nil {
		diskBytes += uint64(fi.Size())
	}
	if depth == 0 {
		jextPath := filepath.Join(opts.PackDir, "journal_extents", fmt.Sprintf("b_%03d.bin", bucket))
		if fi, err := os.Stat(jextPath); err == nil {
			diskBytes += uint64(fi.Size())
		}
	}

	if diskBytes == 0 {
		return nil
	}

	if diskBytes <= spillThreshold || depth >= maxSpillDepth {
		err := processBucketStreams(inoPath, fePath, m, skel, devFile, tsvBuf, opts, importSet, chunkAffinityMap, journalExts, fsbToOff, inodeBuf, copyBuf, pendingDirs, agCounts, stats)
		if tsvBuf != nil {
			_ = tsvBuf.Flush()
		}
		reclaimIfHighMemory(memLimit)
		return err
	}

	// Oversized bucket detected: spill to 16 temporary sub-buckets using secondary hash (ino / hashDivisor) % 16.
	// Note: because NumBuckets and 16 are powers of 2, low-32-bit ino still maps identically (while hashDivisor*16 <= 2^32).
	spillBase := opts.SpillDir
	if spillBase == "" {
		spillBase = "."
	}
	subDir, err := os.MkdirTemp(spillBase, fmt.Sprintf(".xfsv5_spill_b%03d_d%d_", bucket, depth))
	if err != nil {
		return fmt.Errorf("create spill dir: %w", err)
	}
	defer os.RemoveAll(subDir)

	stats.SpilledBuckets++

	subInoPaths, subFEPaths, err := splitBucketToSubFiles(inoPath, fePath, subDir, hashDivisor)
	if err != nil {
		return fmt.Errorf("spill split bucket %d (depth %d): %w", bucket, depth, err)
	}

	nextDiv := hashDivisor * spillFanout
	for s := 0; s < spillFanout; s++ {
		if err := processBucketFilesRecursive(
			subInoPaths[s], subFEPaths[s], bucket, depth+1, nextDiv,
			m, skel, devFile, tsvBuf, opts, importSet, chunkAffinityMap, journalExts,
			fsbToOff, inodeBuf, copyBuf, pendingDirs, agCounts, stats,
		); err != nil {
			return fmt.Errorf("spill sub-bucket %d/%d: %w", bucket, s, err)
		}
		_ = os.Remove(subInoPaths[s])
		_ = os.Remove(subFEPaths[s])
	}
	return nil
}

func splitBucketToSubFiles(inoPath, fePath, subDir string, numBuckets uint64) ([]string, []string, error) {
	subInoPaths := make([]string, spillFanout)
	subFEPaths := make([]string, spillFanout)
	inoFiles := make([]*os.File, spillFanout)
	inoBufs := make([]*bufio.Writer, spillFanout)
	feFiles := make([]*os.File, spillFanout)
	feBufs := make([]*bufio.Writer, spillFanout)

	cleanup := func() {
		for i := 0; i < spillFanout; i++ {
			if inoBufs[i] != nil {
				_ = inoBufs[i].Flush()
			}
			if inoFiles[i] != nil {
				_ = inoFiles[i].Close()
			}
			if feBufs[i] != nil {
				_ = feBufs[i].Flush()
			}
			if feFiles[i] != nil {
				_ = feFiles[i].Close()
			}
		}
	}

	for i := 0; i < spillFanout; i++ {
		subInoPaths[i] = filepath.Join(subDir, fmt.Sprintf("ino_%02d.bin", i))
		f1, err := os.Create(subInoPaths[i])
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		inoFiles[i] = f1
		inoBufs[i] = bufio.NewWriterSize(f1, 32*1024)

		subFEPaths[i] = filepath.Join(subDir, fmt.Sprintf("fe_%02d.bin", i))
		f2, err := os.Create(subFEPaths[i])
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		feFiles[i] = f2
		feBufs[i] = bufio.NewWriterSize(f2, 32*1024)
	}

	var rawIno [pack.InodeRecSize]byte
	if err := pack.StreamInodesPath(inoPath, func(rec pack.InodeRec) error {
		sub := int((rec.Ino / numBuckets) % spillFanout)
		pack.EncodeInodeRec(rawIno[:], rec)
		_, err := inoBufs[sub].Write(rawIno[:])
		return err
	}); err != nil {
		cleanup()
		return nil, nil, err
	}

	var feHdr [21]byte
	if err := pack.StreamFileEdgesPath(fePath, func(fileIno, dirIno uint64, ftype, flags, tier uint8, name []byte) error {
		sub := int((fileIno / numBuckets) % spillFanout)
		binary.LittleEndian.PutUint64(feHdr[0:8], fileIno)
		binary.LittleEndian.PutUint64(feHdr[8:16], dirIno)
		feHdr[16] = ftype
		feHdr[17] = flags
		feHdr[18] = tier
		binary.LittleEndian.PutUint16(feHdr[19:21], uint16(len(name)))
		if _, err := feBufs[sub].Write(feHdr[:]); err != nil {
			return err
		}
		if len(name) > 0 {
			if _, err := feBufs[sub].Write(name); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		cleanup()
		return nil, nil, err
	}

	cleanup()
	return subInoPaths, subFEPaths, nil
}

// reclaimIfHighMemory triggers GC and returns unused heap pages to the OS when HeapInuse exceeds 70% of memLimit.
func reclaimIfHighMemory(memLimit uint64) {
	if memLimit == 0 {
		return
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapInuse > (memLimit*7)/10 {
		runtime.GC()
		debug.FreeOSMemory()
	}
}
