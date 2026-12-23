// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package pack

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"xfsv5_undelete/internal/xfsv5"
)

const (
	DefaultBuckets = 256

	// Confidence tiers matching SPEC.txt
	Tier1Certain  uint8 = 1
	Tier2Inferred uint8 = 2
	Tier3Cluster  uint8 = 3

	// Edge flags
	EdgeFlagDeleted uint8 = 1 << 0
	EdgeFlagDotDot  uint8 = 1 << 1 // Unnamed parent link derived from ".."
	EdgeFlagBadCRC  uint8 = 1 << 2 // Salvaged from CRC-failed but structurally valid block
	EdgeFlagJournal uint8 = 1 << 3 // Recovered from historical XFS Journal transaction

	// Inode record flags
	InodeFlagHasResidualFork uint8 = 1 << 0 // Deleted inode retains non-zero data fork bytes (potential residual extents)

	// Inode record size on disk (fixed 56 bytes, 8-byte aligned, includes GID, MTimeSec, and Gen)
	InodeRecSize = 56
)

// ByteRange represents a scanned byte interval [Start, End).
type ByteRange struct {
	Start uint64 `json:"start"`
	End   uint64 `json:"end"`
}

// Manifest stores scan pack metadata and checkpoint state.
type Manifest struct {
	Version        int         `json:"version"`
	ScanMode       string      `json:"scan_mode,omitempty"` // "full" or "fast"
	UUID           string      `json:"uuid"`
	Target         string      `json:"target"`
	DeviceSize     uint64      `json:"device_size"`
	BlockSize      uint32      `json:"block_size"`
	DirBlockSize   uint32      `json:"dir_block_size"`
	InodeSize      uint16      `json:"inode_size"`
	AGBlocks       uint32      `json:"ag_blocks"`
	AGCount        uint32      `json:"ag_count"`
	AGBlkLog       uint8       `json:"ag_blk_log"`
	RootIno        uint64      `json:"root_ino"`
	MaxIno         uint64      `json:"max_ino"`
	NumBuckets     int         `json:"num_buckets"`
	Ranges         []ByteRange `json:"ranges"`
	JournalScanned bool        `json:"journal_scanned,omitempty"`
	DirEdges       uint64      `json:"dir_edges"`
	FileEdges      uint64      `json:"file_edges"`
	Inodes         uint64      `json:"inodes"`
	DeletedInos    uint64      `json:"deleted_inodes"`
}

// DirEdgeRec represents a directory-to-directory edge record in dir_edges.bin.
type DirEdgeRec struct {
	ParentIno uint64
	DirIno    uint64
	Flags     uint8
	Tier      uint8
	Name      string
}

// FileEdgeRec represents a directory-to-file edge record in file_edges/b_XXX.bin.
type FileEdgeRec struct {
	FileIno uint64
	DirIno  uint64
	FType   uint8
	Flags   uint8
	Tier    uint8
	Name    string
}

// InodeRec is a fixed-size (56-byte), pointer-free inode index entry.
type InodeRec struct {
	Ino        uint64
	DiskOffset uint64
	Size       uint64
	CTimeSec   int64
	MTimeSec   int64
	UID        uint32
	GID        uint32
	Gen        uint32
	Mode       uint16
	Format     uint8
	Flags      uint8
}

// JournalExtRec stores a historical regular file's size and extents recovered from XFS_ILOG_DEXT.
type JournalExtRec struct {
	Ino      uint64
	Size     uint64
	LSN      uint64
	MTimeSec int64
	UID      uint32
	GID      uint32
	Mode     uint16
	Extents  []xfsv5.Extent
}

// Writer appends scan results sequentially into a pack directory.
// Safe for concurrent use by multiple scanner workers with lock-free atomic stats.
type Writer struct {
	dir        string
	numBuckets int
	manifest   Manifest

	dirMu   sync.Mutex
	dirFile *os.File
	dirBuf  *bufio.Writer

	jextFlags int
	jextMu    []sync.Mutex
	jextFiles []*os.File
	jextBufs  []*bufio.Writer

	feMu    []sync.Mutex
	feFiles []*os.File
	feBufs  []*bufio.Writer

	inoMu    []sync.Mutex
	inoFiles []*os.File
	inoBufs  []*bufio.Writer

	dirEdgesCnt    atomic.Uint64
	fileEdgesCnt   atomic.Uint64
	inodesCnt      atomic.Uint64
	deletedInosCnt atomic.Uint64
	onWrite        func(uint64)

	metaMu     sync.Mutex
	manifestMu sync.Mutex
}

// SetWriteObserver registers a lock-free callback invoked with bytes written to pack streams.
func (w *Writer) SetWriteObserver(fn func(uint64)) {
	w.onWrite = fn
}

// CreateWriter initializes a brand-new scan pack directory.
// Refuses to silently append into an already-populated pack unless OpenOrCreateWriter(..., resume=true) is used.
func CreateWriter(dir string, m Manifest) (*Writer, error) {
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err == nil {
		return nil, fmt.Errorf("pack directory %s already exists; pass -resume to continue or choose a new -out directory", dir)
	}
	return openWriter(dir, m, false)
}

// OpenOrCreateWriter opens an existing pack for resume (truncating any crash-induced partial tail records),
// or creates a new pack directory if none exists.
func OpenOrCreateWriter(dir string, m Manifest, resume bool) (*Writer, error) {
	if resume {
		existing, err := ReadManifest(dir)
		if err == nil {
			if m.UUID != "" && existing.UUID != "" && existing.UUID != m.UUID {
				return nil, fmt.Errorf("resume UUID mismatch: pack has %s, requested %s", existing.UUID, m.UUID)
			}
			// Heal any partial tail records left by a previous crash before appending
			if err := truncatePartialTails(dir, existing.NumBuckets); err != nil {
				return nil, fmt.Errorf("repair partial tail records: %w", err)
			}
			return openWriter(dir, existing, true)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return CreateWriter(dir, m)
}

func openWriter(dir string, m Manifest, resuming bool) (*Writer, error) {
	if m.NumBuckets <= 0 {
		m.NumBuckets = DefaultBuckets
	}
	// Ensure NumBuckets is a power of 2 so uint64(ino)%N == uint32(ino)%N (required for Tier 2 low32 Join).
	p := 1
	for p < m.NumBuckets {
		p <<= 1
	}
	m.NumBuckets = p
	m.Version = 1

	if err := os.MkdirAll(filepath.Join(dir, "file_edges"), 0755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "inodes"), 0755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "journal_extents"), 0755); err != nil {
		return nil, err
	}

	// Automatically raise soft RLIMIT_NOFILE when NumBuckets needs more file descriptors (e.g. -buckets 512/1024)
	ensureFDLimit(uint64(m.NumBuckets)*3 + 64)

	flags := os.O_CREATE | os.O_WRONLY
	if resuming {
		flags |= os.O_APPEND
	} else {
		flags |= os.O_TRUNC
	}

	dirFile, err := os.OpenFile(filepath.Join(dir, "dir_edges.bin"), flags, 0644)
	if err != nil {
		return nil, err
	}

	w := &Writer{
		dir:        dir,
		numBuckets: m.NumBuckets,
		manifest:   m,
		dirFile:    dirFile,
		dirBuf:     bufio.NewWriterSize(dirFile, 256*1024),
		jextFlags:  flags,
		jextMu:     make([]sync.Mutex, m.NumBuckets),
		jextFiles:  make([]*os.File, m.NumBuckets),
		jextBufs:   make([]*bufio.Writer, m.NumBuckets),
		feMu:       make([]sync.Mutex, m.NumBuckets),
		feFiles:    make([]*os.File, m.NumBuckets),
		feBufs:     make([]*bufio.Writer, m.NumBuckets),
		inoMu:      make([]sync.Mutex, m.NumBuckets),
		inoFiles:   make([]*os.File, m.NumBuckets),
		inoBufs:    make([]*bufio.Writer, m.NumBuckets),
	}
	w.dirEdgesCnt.Store(m.DirEdges)
	w.fileEdgesCnt.Store(m.FileEdges)
	w.inodesCnt.Store(m.Inodes)
	w.deletedInosCnt.Store(m.DeletedInos)

	for i := 0; i < m.NumBuckets; i++ {
		fePath := filepath.Join(dir, "file_edges", fmt.Sprintf("b_%03d.bin", i))
		ff, err := os.OpenFile(fePath, flags, 0644)
		if err != nil {
			w.Close()
			return nil, err
		}
		w.feFiles[i] = ff
		w.feBufs[i] = bufio.NewWriterSize(ff, 32*1024)

		inoPath := filepath.Join(dir, "inodes", fmt.Sprintf("b_%03d.bin", i))
		inf, err := os.OpenFile(inoPath, flags, 0644)
		if err != nil {
			w.Close()
			return nil, err
		}
		w.inoFiles[i] = inf
		w.inoBufs[i] = bufio.NewWriterSize(inf, 32*1024)
	}

	if err := w.SaveManifest(); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

// WriteDirEdge appends a directory-to-directory edge record.
func (w *Writer) WriteDirEdge(rec DirEdgeRec) error {
	nameBytes := []byte(rec.Name)
	if len(nameBytes) > 65535 {
		nameBytes = nameBytes[:65535]
	}
	var hdr [20]byte
	binary.LittleEndian.PutUint64(hdr[0:8], rec.ParentIno)
	binary.LittleEndian.PutUint64(hdr[8:16], rec.DirIno)
	hdr[16] = rec.Flags
	hdr[17] = rec.Tier
	binary.LittleEndian.PutUint16(hdr[18:20], uint16(len(nameBytes)))

	w.dirMu.Lock()
	_, err := w.dirBuf.Write(hdr[:])
	if err == nil && len(nameBytes) > 0 {
		_, err = w.dirBuf.Write(nameBytes)
	}
	w.dirMu.Unlock()
	if err != nil {
		return err
	}

	w.dirEdgesCnt.Add(1)
	if w.onWrite != nil {
		w.onWrite(uint64(len(hdr) + len(nameBytes)))
	}
	return nil
}

// WriteFileEdge appends a directory-to-file edge record to its hash bucket.
func (w *Writer) WriteFileEdge(rec FileEdgeRec) error {
	nameBytes := []byte(rec.Name)
	if len(nameBytes) > 65535 {
		nameBytes = nameBytes[:65535]
	}
	var hdr [21]byte
	binary.LittleEndian.PutUint64(hdr[0:8], rec.FileIno)
	binary.LittleEndian.PutUint64(hdr[8:16], rec.DirIno)
	hdr[16] = rec.FType
	hdr[17] = rec.Flags
	hdr[18] = rec.Tier
	binary.LittleEndian.PutUint16(hdr[19:21], uint16(len(nameBytes)))

	b := int(rec.FileIno % uint64(w.numBuckets))
	w.feMu[b].Lock()
	_, err := w.feBufs[b].Write(hdr[:])
	if err == nil && len(nameBytes) > 0 {
		_, err = w.feBufs[b].Write(nameBytes)
	}
	w.feMu[b].Unlock()
	if err != nil {
		return err
	}

	w.fileEdgesCnt.Add(1)
	if w.onWrite != nil {
		w.onWrite(uint64(len(hdr) + len(nameBytes)))
	}
	return nil
}

// WriteInode appends a fixed-size 52-byte inode index record to its hash bucket.
func (w *Writer) WriteInode(rec InodeRec) error {
	var raw [InodeRecSize]byte
	EncodeInodeRec(raw[:], rec)

	b := int(rec.Ino % uint64(w.numBuckets))
	w.inoMu[b].Lock()
	_, err := w.inoBufs[b].Write(raw[:])
	w.inoMu[b].Unlock()
	if err != nil {
		return err
	}

	w.inodesCnt.Add(1)
	if rec.Mode == 0 {
		w.deletedInosCnt.Add(1)
	}
	if w.onWrite != nil {
		w.onWrite(InodeRecSize)
	}
	return nil
}

// WriteJournalExt appends a historical regular file extent record recovered from XFS_ILOG_DEXT.
// Wire format: 44-byte header + NumExtents * 21 bytes (StartOff 8 + StartBlock 8 + BlockCount 4 + Unwritten 1).
func (w *Writer) WriteJournalExt(rec JournalExtRec) error {
	if len(rec.Extents) == 0 || len(rec.Extents) > 65535 {
		return nil
	}
	var hdr [44]byte
	binary.LittleEndian.PutUint64(hdr[0:8], rec.Ino)
	binary.LittleEndian.PutUint64(hdr[8:16], rec.Size)
	binary.LittleEndian.PutUint64(hdr[16:24], rec.LSN)
	binary.LittleEndian.PutUint64(hdr[24:32], uint64(rec.MTimeSec))
	binary.LittleEndian.PutUint32(hdr[32:36], rec.UID)
	binary.LittleEndian.PutUint32(hdr[36:40], rec.GID)
	binary.LittleEndian.PutUint16(hdr[40:42], rec.Mode)
	binary.LittleEndian.PutUint16(hdr[42:44], uint16(len(rec.Extents)))

	extBuf := make([]byte, len(rec.Extents)*21)
	for i, e := range rec.Extents {
		off := i * 21
		binary.LittleEndian.PutUint64(extBuf[off:off+8], e.StartOff)
		binary.LittleEndian.PutUint64(extBuf[off+8:off+16], e.StartBlock)
		binary.LittleEndian.PutUint32(extBuf[off+16:off+20], e.BlockCount)
		if e.Unwritten {
			extBuf[off+20] = 1
		}
	}

	b := int(rec.Ino & uint64(w.numBuckets-1))
	w.jextMu[b].Lock()
	if w.jextBufs[b] == nil {
		p := filepath.Join(w.dir, "journal_extents", fmt.Sprintf("b_%03d.bin", b))
		jf, openErr := os.OpenFile(p, w.jextFlags, 0644)
		if openErr != nil {
			w.jextMu[b].Unlock()
			return openErr
		}
		w.jextFiles[b] = jf
		w.jextBufs[b] = bufio.NewWriterSize(jf, 32*1024)
	}
	_, err := w.jextBufs[b].Write(hdr[:])
	if err == nil {
		_, err = w.jextBufs[b].Write(extBuf)
	}
	w.jextMu[b].Unlock()
	if err != nil {
		return err
	}
	if w.onWrite != nil {
		w.onWrite(uint64(len(hdr) + len(extBuf)))
	}
	return nil
}

func loadJournalExtentsFile(path string, filterBucket int, numBuckets int, res map[uint64]JournalExtRec) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 256*1024)
	var hdr [44]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return err
		}
		nExt := int(binary.LittleEndian.Uint16(hdr[42:44]))
		extBuf := make([]byte, nExt*21)
		if _, err := io.ReadFull(r, extBuf); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			return err
		}
		ino := binary.LittleEndian.Uint64(hdr[0:8])
		if filterBucket >= 0 && numBuckets > 0 && int(ino&uint64(numBuckets-1)) != filterBucket {
			continue
		}
		rec := JournalExtRec{
			Ino:      ino,
			Size:     binary.LittleEndian.Uint64(hdr[8:16]),
			LSN:      binary.LittleEndian.Uint64(hdr[16:24]),
			MTimeSec: int64(binary.LittleEndian.Uint64(hdr[24:32])),
			UID:      binary.LittleEndian.Uint32(hdr[32:36]),
			GID:      binary.LittleEndian.Uint32(hdr[36:40]),
			Mode:     binary.LittleEndian.Uint16(hdr[40:42]),
			Extents:  make([]xfsv5.Extent, nExt),
		}
		for i := 0; i < nExt; i++ {
			off := i * 21
			rec.Extents[i] = xfsv5.Extent{
				StartOff:   binary.LittleEndian.Uint64(extBuf[off : off+8]),
				StartBlock: binary.LittleEndian.Uint64(extBuf[off+8 : off+16]),
				BlockCount: binary.LittleEndian.Uint32(extBuf[off+16 : off+20]),
				Unwritten:  extBuf[off+20] != 0,
			}
		}
		if prev, exists := res[rec.Ino]; !exists {
			res[rec.Ino] = rec
		} else {
			res[rec.Ino] = mergeJournalExtRec(prev, rec)
		}
	}
	return nil
}

// LoadJournalExtentsBucket loads historical/BMA3 file extents for a single hash bucket,
// preventing OOM on 500TB fragmented volumes. Transparently supports legacy unbucketed journal_extents.bin.
func LoadJournalExtentsBucket(packDir string, bucket int, numBuckets int) (map[uint64]JournalExtRec, error) {
	res := make(map[uint64]JournalExtRec)
	bPath := filepath.Join(packDir, "journal_extents", fmt.Sprintf("b_%03d.bin", bucket))
	if err := loadJournalExtentsFile(bPath, -1, 0, res); err != nil {
		return nil, err
	}
	// Also read legacy single journal_extents.bin (if present from older packs) filtered to this bucket
	legacyPath := filepath.Join(packDir, "journal_extents.bin")
	if err := loadJournalExtentsFile(legacyPath, bucket, numBuckets, res); err != nil {
		return nil, err
	}
	if len(res) == 0 {
		return nil, nil
	}
	return res, nil
}

// LoadJournalExtents loads all historical file extent records from both bucketed journal_extents/ and legacy journal_extents.bin.
func LoadJournalExtents(packDir string) (map[uint64]JournalExtRec, error) {
	res := make(map[uint64]JournalExtRec)
	if entries, err := os.ReadDir(filepath.Join(packDir, "journal_extents")); err == nil {
		for _, ent := range entries {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".bin") {
				continue
			}
			if err := loadJournalExtentsFile(filepath.Join(packDir, "journal_extents", ent.Name()), -1, 0, res); err != nil {
				return nil, err
			}
		}
	}
	if err := loadJournalExtentsFile(filepath.Join(packDir, "journal_extents.bin"), -1, 0, res); err != nil {
		return nil, err
	}
	if len(res) == 0 {
		return nil, nil
	}
	return res, nil
}

// MarkJournalScanned records in manifest.json that the internal XFS Journal has been scanned.
func (w *Writer) MarkJournalScanned() {
	w.metaMu.Lock()
	w.manifest.JournalScanned = true
	w.metaMu.Unlock()
}

func ensureFDLimit(needed uint64) {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return
	}
	if lim.Cur >= needed {
		return
	}
	target := needed
	if target > lim.Max {
		target = lim.Max
	}
	if target > lim.Cur {
		lim.Cur = target
		_ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim)
	}
}

// mergeJournalExtRec merges two extent records for the same inode:
//   - Exact XFS_ILOG_DEXT snapshots (LSN > 0) always take priority over block-aligned EFI/BMA3 records (LSN == 0).
//   - Multiple LSN == 0 records (e.g. multiple BMA3 leaf blocks of a large fragmented file) have their
//     extents merged, sorted by StartOff, deduplicated, and Size updated to the maximum end offset.
func mergeJournalExtRec(prev, next JournalExtRec) JournalExtRec {
	if prev.LSN > 0 && next.LSN == 0 {
		return prev
	}
	if next.LSN > 0 && prev.LSN == 0 {
		return next
	}
	if prev.LSN > 0 && next.LSN > 0 {
		if next.LSN >= prev.LSN {
			return next
		}
		return prev
	}
	// Both have LSN == 0 (EFI or multi-leaf BMA3 blocks): merge & sort extents by StartOff
	combined := make([]xfsv5.Extent, 0, len(prev.Extents)+len(next.Extents))
	combined = append(combined, prev.Extents...)
	combined = append(combined, next.Extents...)
	slices.SortFunc(combined, func(a, b xfsv5.Extent) int {
		if a.StartOff != b.StartOff {
			return cmpU64(a.StartOff, b.StartOff)
		}
		return cmpU64(a.StartBlock, b.StartBlock)
	})
	dedup := combined[:0]
	for _, e := range combined {
		if len(dedup) > 0 && dedup[len(dedup)-1].StartOff == e.StartOff && dedup[len(dedup)-1].StartBlock == e.StartBlock {
			continue
		}
		dedup = append(dedup, e)
	}
	prev.Extents = dedup
	if next.Size > prev.Size {
		prev.Size = next.Size
	}
	return prev
}

// RecordRange records a completed byte range and coalesces adjacent/overlapping ranges.
func (w *Writer) RecordRange(r ByteRange) {
	if r.Start >= r.End {
		return
	}
	w.metaMu.Lock()
	w.manifest.Ranges = CoalesceRanges(append(w.manifest.Ranges, r))
	w.metaMu.Unlock()
}

// UpdateGeometry records verified filesystem geometry from a matching (possibly backup) superblock.
func (w *Writer) UpdateGeometry(sb *xfsv5.Superblock) {
	w.metaMu.Lock()
	if w.manifest.AGBlocks == 0 {
		w.manifest.BlockSize = sb.BlockSize
		w.manifest.DirBlockSize = sb.DirBlockSize()
		w.manifest.InodeSize = sb.InodeSize
		w.manifest.AGBlocks = sb.AGBlocks
		w.manifest.AGCount = sb.AGCount
		w.manifest.AGBlkLog = sb.AGBlkLog
		w.manifest.RootIno = sb.RootIno
		w.manifest.MaxIno = sb.MaxIno()
	}
	w.metaMu.Unlock()
}

// SetInferredAGGeometry sets AGBlocks and AGBlkLog solved exactly from v5 inode (di_ino, absOff) pairs.
func (w *Writer) SetInferredAGGeometry(agBlocks uint32, agBlkLog uint8) {
	w.metaMu.Lock()
	if w.manifest.AGBlocks == 0 && agBlocks > 0 {
		w.manifest.AGBlocks = agBlocks
		w.manifest.AGBlkLog = agBlkLog
	}
	w.metaMu.Unlock()
}

// Flush flushes all buffered streams and writes manifest.json.
func (w *Writer) Flush() error {
	w.dirMu.Lock()
	err := w.dirBuf.Flush()
	w.dirMu.Unlock()
	if err != nil {
		return err
	}
	for i := 0; i < w.numBuckets; i++ {
		w.jextMu[i].Lock()
		if w.jextBufs[i] != nil {
			if e := w.jextBufs[i].Flush(); e != nil && err == nil {
				err = e
			}
		}
		w.jextMu[i].Unlock()

		w.feMu[i].Lock()
		if w.feBufs[i] != nil {
			if e := w.feBufs[i].Flush(); e != nil && err == nil {
				err = e
			}
		}
		w.feMu[i].Unlock()

		w.inoMu[i].Lock()
		if w.inoBufs[i] != nil {
			if e := w.inoBufs[i].Flush(); e != nil && err == nil {
				err = e
			}
		}
		w.inoMu[i].Unlock()
	}
	if err != nil {
		return err
	}
	return w.SaveManifest()
}

// SaveManifest atomically writes manifest.json (serialized across concurrent workers).
func (w *Writer) SaveManifest() error {
	w.manifestMu.Lock()
	defer w.manifestMu.Unlock()
	return WriteManifest(w.dir, w.Manifest())
}

// Manifest returns a thread-safe snapshot of the current manifest.
func (w *Writer) Manifest() Manifest {
	w.metaMu.Lock()
	m := w.manifest
	rangesCopy := make([]ByteRange, len(m.Ranges))
	copy(rangesCopy, m.Ranges)
	m.Ranges = rangesCopy
	w.metaMu.Unlock()

	m.DirEdges = w.dirEdgesCnt.Load()
	m.FileEdges = w.fileEdgesCnt.Load()
	m.Inodes = w.inodesCnt.Load()
	m.DeletedInos = w.deletedInosCnt.Load()
	return m
}

// Close flushes and closes all open files.
func (w *Writer) Close() error {
	var firstErr error
	if w.dirBuf != nil {
		if err := w.Flush(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if w.dirFile != nil {
		if err := w.dirFile.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for i := 0; i < len(w.jextFiles); i++ {
		if w.jextFiles[i] != nil {
			if err := w.jextFiles[i].Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	for i := 0; i < len(w.feFiles); i++ {
		if w.feFiles[i] != nil {
			if err := w.feFiles[i].Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if w.inoFiles[i] != nil {
			if err := w.inoFiles[i].Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// EncodeInodeRec encodes an InodeRec into a 56-byte slice.
func EncodeInodeRec(dst []byte, r InodeRec) {
	binary.LittleEndian.PutUint64(dst[0:8], r.Ino)
	binary.LittleEndian.PutUint64(dst[8:16], r.DiskOffset)
	binary.LittleEndian.PutUint64(dst[16:24], r.Size)
	binary.LittleEndian.PutUint64(dst[24:32], uint64(r.CTimeSec))
	binary.LittleEndian.PutUint64(dst[32:40], uint64(r.MTimeSec))
	binary.LittleEndian.PutUint32(dst[40:44], r.UID)
	binary.LittleEndian.PutUint32(dst[44:48], r.GID)
	binary.LittleEndian.PutUint32(dst[48:52], r.Gen)
	binary.LittleEndian.PutUint16(dst[52:54], r.Mode)
	dst[54] = r.Format
	dst[55] = r.Flags
}

// DecodeInodeRec decodes a 56-byte slice into an InodeRec.
func DecodeInodeRec(src []byte) InodeRec {
	return InodeRec{
		Ino:        binary.LittleEndian.Uint64(src[0:8]),
		DiskOffset: binary.LittleEndian.Uint64(src[8:16]),
		Size:       binary.LittleEndian.Uint64(src[16:24]),
		CTimeSec:   int64(binary.LittleEndian.Uint64(src[24:32])),
		MTimeSec:   int64(binary.LittleEndian.Uint64(src[32:40])),
		UID:        binary.LittleEndian.Uint32(src[40:44]),
		GID:        binary.LittleEndian.Uint32(src[44:48]),
		Gen:        binary.LittleEndian.Uint32(src[48:52]),
		Mode:       binary.LittleEndian.Uint16(src[52:54]),
		Format:     src[54],
		Flags:      src[55],
	}
}

// CoalesceRanges sorts and merges overlapping or adjacent byte ranges in O(n log n).
func CoalesceRanges(ranges []ByteRange) []ByteRange {
	if len(ranges) <= 1 {
		return ranges
	}
	sorted := make([]ByteRange, len(ranges))
	copy(sorted, ranges)
	slices.SortFunc(sorted, func(a, b ByteRange) int {
		if a.Start < b.Start {
			return -1
		}
		if a.Start > b.Start {
			return 1
		}
		return 0
	})
	out := make([]ByteRange, 0, len(sorted))
	cur := sorted[0]
	for i := 1; i < len(sorted); i++ {
		if sorted[i].Start <= cur.End {
			if sorted[i].End > cur.End {
				cur.End = sorted[i].End
			}
		} else {
			out = append(out, cur)
			cur = sorted[i]
		}
	}
	out = append(out, cur)
	return out
}

// SubtractRanges returns the sub-ranges of target that are NOT covered by completed.
func SubtractRanges(target ByteRange, completed []ByteRange) []ByteRange {
	if target.Start >= target.End {
		return nil
	}
	merged := CoalesceRanges(completed)
	var rem []ByteRange
	cur := target.Start
	for _, c := range merged {
		if c.End <= cur {
			continue
		}
		if c.Start >= target.End {
			break
		}
		if c.Start > cur {
			rem = append(rem, ByteRange{Start: cur, End: c.Start})
		}
		if c.End > cur {
			cur = c.End
		}
		if cur >= target.End {
			break
		}
	}
	if cur < target.End {
		rem = append(rem, ByteRange{Start: cur, End: target.End})
	}
	return rem
}

// ReadManifest loads manifest.json from a pack directory.
func ReadManifest(dir string) (Manifest, error) {
	var m Manifest
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	return m, nil
}

// WriteManifest atomically writes manifest.json to a pack directory.
func WriteManifest(dir string, m Manifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "manifest.json.tmp")
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "manifest.json"))
}

// StreamDirEdges sequentially reads all complete DirEdgeRec records from dir_edges.bin.
// Tolerates a crash-induced truncated trailing record gracefully.
func StreamDirEdges(packDir string, fn func(parentIno, dirIno uint64, flags, tier uint8, name []byte) error) error {
	f, err := os.Open(filepath.Join(packDir, "dir_edges.bin"))
	if err != nil {
		return err
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 512*1024)
	var hdr [20]byte
	nameBuf := make([]byte, 256)

	for {
		_, err := io.ReadFull(r, hdr[:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		if err != nil {
			return err
		}
		parentIno := binary.LittleEndian.Uint64(hdr[0:8])
		dirIno := binary.LittleEndian.Uint64(hdr[8:16])
		flags := hdr[16]
		tier := hdr[17]
		nameLen := int(binary.LittleEndian.Uint16(hdr[18:20]))
		if nameLen > cap(nameBuf) {
			nameBuf = make([]byte, nameLen)
		}
		name := nameBuf[:nameLen]
		if nameLen > 0 {
			if _, err := io.ReadFull(r, name); err != nil {
				if err == io.EOF || err == io.ErrUnexpectedEOF {
					return nil
				}
				return err
			}
		}
		if err := fn(parentIno, dirIno, flags, tier, name); err != nil {
			return err
		}
	}
}

// StreamFileEdgesBucket sequentially reads all complete records from file_edges/b_XXX.bin.
func StreamFileEdgesBucket(packDir string, bucket int, fn func(fileIno, dirIno uint64, ftype, flags, tier uint8, name []byte) error) error {
	return StreamFileEdgesPath(filepath.Join(packDir, "file_edges", fmt.Sprintf("b_%03d.bin", bucket)), fn)
}

// StreamFileEdgesPath sequentially reads all complete file edge records from an arbitrary file path.
// Tolerates a crash-induced truncated trailing record gracefully.
func StreamFileEdgesPath(path string, fn func(fileIno, dirIno uint64, ftype, flags, tier uint8, name []byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 512*1024)
	var hdr [21]byte
	nameBuf := make([]byte, 256)

	for {
		_, err := io.ReadFull(r, hdr[:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		if err != nil {
			return err
		}
		fileIno := binary.LittleEndian.Uint64(hdr[0:8])
		dirIno := binary.LittleEndian.Uint64(hdr[8:16])
		ftype := hdr[16]
		flags := hdr[17]
		tier := hdr[18]
		nameLen := int(binary.LittleEndian.Uint16(hdr[19:21]))
		if nameLen > cap(nameBuf) {
			nameBuf = make([]byte, nameLen)
		}
		name := nameBuf[:nameLen]
		if nameLen > 0 {
			if _, err := io.ReadFull(r, name); err != nil {
				if err == io.EOF || err == io.ErrUnexpectedEOF {
					return nil
				}
				return err
			}
		}
		if err := fn(fileIno, dirIno, ftype, flags, tier, name); err != nil {
			return err
		}
	}
}

// StreamInodesBucket sequentially reads all complete 56B records from inodes/b_XXX.bin.
func StreamInodesBucket(packDir string, bucket int, fn func(rec InodeRec) error) error {
	return StreamInodesPath(filepath.Join(packDir, "inodes", fmt.Sprintf("b_%03d.bin", bucket)), fn)
}

// StreamInodesPath sequentially reads all complete 56B inode records from an arbitrary file path.
// Tolerates a crash-induced truncated trailing record gracefully.
func StreamInodesPath(path string, fn func(rec InodeRec) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 512*1024)
	var raw [InodeRecSize]byte
	for {
		_, err := io.ReadFull(r, raw[:])
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(DecodeInodeRec(raw[:])); err != nil {
			return err
		}
	}
}

// truncatePartialTails scans existing pack stream files and truncates any incomplete trailing record
// so that O_APPEND during --resume never leaves a half-record in the middle of a stream.
func truncatePartialTails(dir string, numBuckets int) error {
	if err := truncateVarRecordFile(filepath.Join(dir, "dir_edges.bin"), 20, 18, 1); err != nil {
		return err
	}
	if err := truncateVarRecordFile(filepath.Join(dir, "journal_extents.bin"), 44, 42, 21); err != nil {
		return err
	}
	for i := 0; i < numBuckets; i++ {
		if err := truncateVarRecordFile(filepath.Join(dir, "journal_extents", fmt.Sprintf("b_%03d.bin", i)), 44, 42, 21); err != nil {
			return err
		}
		fePath := filepath.Join(dir, "file_edges", fmt.Sprintf("b_%03d.bin", i))
		if err := truncateVarRecordFile(fePath, 21, 19, 1); err != nil {
			return err
		}
		inoPath := filepath.Join(dir, "inodes", fmt.Sprintf("b_%03d.bin", i))
		if fi, err := os.Stat(inoPath); err == nil {
			rem := fi.Size() % InodeRecSize
			if rem != 0 {
				if err := os.Truncate(inoPath, fi.Size()-rem); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func truncateVarRecordFile(path string, hdrSize, countOff, itemScale int) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0644)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 256*1024)
	hdr := make([]byte, hdrSize)
	var validBytes int64
	for {
		if _, err := io.ReadFull(r, hdr); err != nil {
			break
		}
		payloadLen := int64(binary.LittleEndian.Uint16(hdr[countOff:countOff+2])) * int64(itemScale)
		if payloadLen > 0 {
			if _, err := io.CopyN(io.Discard, r, payloadLen); err != nil {
				break
			}
		}
		validBytes += int64(hdrSize) + payloadLen
	}
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if validBytes < fi.Size() {
		return f.Truncate(validBytes)
	}
	return nil
}

// Merge merges multiple shard packs into a single destination pack, coalescing ranges
// and deduplicating overlapping records (by DiskOffset for inodes and key tuple for edges).
func Merge(dstDir string, srcDirs []string) (Manifest, error) {
	var out Manifest
	if len(srcDirs) == 0 {
		return out, fmt.Errorf("no source packs provided")
	}

	for i, d := range srcDirs {
		m, err := ReadManifest(d)
		if err != nil {
			return out, fmt.Errorf("read manifest %s: %w", d, err)
		}
		if i == 0 {
			out = m
			out.Ranges = nil
			out.DirEdges = 0
			out.FileEdges = 0
			out.Inodes = 0
			out.DeletedInos = 0
		} else {
			if m.UUID != out.UUID {
				return out, fmt.Errorf("UUID mismatch in %s: got %s want %s", d, m.UUID, out.UUID)
			}
			if m.NumBuckets != out.NumBuckets {
				return out, fmt.Errorf("bucket count mismatch in %s: got %d want %d", d, m.NumBuckets, out.NumBuckets)
			}
		}
		out.Ranges = append(out.Ranges, m.Ranges...)
		if m.RootIno != 0 && out.RootIno == 0 {
			out.RootIno = m.RootIno
		}
		if m.AGBlocks != 0 && out.AGBlocks == 0 {
			out.BlockSize = m.BlockSize
			out.DirBlockSize = m.DirBlockSize
			out.InodeSize = m.InodeSize
			out.AGBlocks = m.AGBlocks
			out.AGCount = m.AGCount
			out.AGBlkLog = m.AGBlkLog
		}
		if m.MaxIno > out.MaxIno {
			out.MaxIno = m.MaxIno
		}
		if m.JournalScanned {
			out.JournalScanned = true
		}
	}
	out.Ranges = CoalesceRanges(out.Ranges)

	w, err := openWriter(dstDir, out, false)
	if err != nil {
		return out, err
	}
	defer w.Close()

	// 1. Pointer-free sort-dedup for dir_edges (zero map/string GC overhead, uint64 arena offset)
	type dirItem struct {
		parent  uint64
		dir     uint64
		nameOff uint64
		nameLen uint16
		flags   uint8
		tier    uint8
	}
	var dirItems []dirItem
	var dirArena []byte
	for _, d := range srcDirs {
		if err := StreamDirEdges(d, func(parentIno, dirIno uint64, flags, tier uint8, name []byte) error {
			off := uint64(len(dirArena))
			dirArena = append(dirArena, name...)
			dirItems = append(dirItems, dirItem{
				parent:  parentIno,
				dir:     dirIno,
				nameOff: off,
				nameLen: uint16(len(name)),
				flags:   flags,
				tier:    tier,
			})
			return nil
		}); err != nil {
			return out, err
		}
	}
	slices.SortFunc(dirItems, func(a, b dirItem) int {
		if a.parent != b.parent {
			return cmpU64(a.parent, b.parent)
		}
		if a.dir != b.dir {
			return cmpU64(a.dir, b.dir)
		}
		if a.flags != b.flags {
			return cmpU8(a.flags, b.flags)
		}
		if a.tier != b.tier {
			return cmpU8(a.tier, b.tier)
		}
		return cmpBytes(dirArena[a.nameOff:a.nameOff+uint64(a.nameLen)], dirArena[b.nameOff:b.nameOff+uint64(b.nameLen)])
	})
	for i, it := range dirItems {
		if i > 0 {
			prev := dirItems[i-1]
			if prev.parent == it.parent && prev.dir == it.dir && prev.flags == it.flags && prev.tier == it.tier &&
				cmpBytes(dirArena[prev.nameOff:prev.nameOff+uint64(prev.nameLen)], dirArena[it.nameOff:it.nameOff+uint64(it.nameLen)]) == 0 {
				continue
			}
		}
		if err := w.WriteDirEdge(DirEdgeRec{
			ParentIno: it.parent,
			DirIno:    it.dir,
			Flags:     it.flags,
			Tier:      it.tier,
			Name:      string(dirArena[it.nameOff : it.nameOff+uint64(it.nameLen)]),
		}); err != nil {
			return out, err
		}
	}
	dirItems = nil
	dirArena = nil

	// 2. Per-bucket merge for file_edges, inodes, and journal_extents (bounded memory per bucket, uint64 arena offset)
	type feItem struct {
		fileIno uint64
		dirIno  uint64
		nameOff uint64
		nameLen uint16
		ftype   uint8
		flags   uint8
		tier    uint8
	}
	for b := 0; b < out.NumBuckets; b++ {
		var feItems []feItem
		var feArena []byte
		for _, d := range srcDirs {
			if err := StreamFileEdgesBucket(d, b, func(fileIno, dirIno uint64, ftype, flags, tier uint8, name []byte) error {
				off := uint64(len(feArena))
				feArena = append(feArena, name...)
				feItems = append(feItems, feItem{
					fileIno: fileIno,
					dirIno:  dirIno,
					nameOff: off,
					nameLen: uint16(len(name)),
					ftype:   ftype,
					flags:   flags,
					tier:    tier,
				})
				return nil
			}); err != nil {
				return out, err
			}
		}
		slices.SortFunc(feItems, func(a, b feItem) int {
			if a.fileIno != b.fileIno {
				return cmpU64(a.fileIno, b.fileIno)
			}
			if a.dirIno != b.dirIno {
				return cmpU64(a.dirIno, b.dirIno)
			}
			if a.flags != b.flags {
				return cmpU8(a.flags, b.flags)
			}
			if a.tier != b.tier {
				return cmpU8(a.tier, b.tier)
			}
			return cmpBytes(feArena[a.nameOff:a.nameOff+uint64(a.nameLen)], feArena[b.nameOff:b.nameOff+uint64(b.nameLen)])
		})
		for i, it := range feItems {
			if i > 0 {
				prev := feItems[i-1]
				if prev.fileIno == it.fileIno && prev.dirIno == it.dirIno && prev.flags == it.flags && prev.tier == it.tier &&
					cmpBytes(feArena[prev.nameOff:prev.nameOff+uint64(prev.nameLen)], feArena[it.nameOff:it.nameOff+uint64(it.nameLen)]) == 0 {
					continue
				}
			}
			if err := w.WriteFileEdge(FileEdgeRec{
				FileIno: it.fileIno,
				DirIno:  it.dirIno,
				FType:   it.ftype,
				Flags:   it.flags,
				Tier:    it.tier,
				Name:    string(feArena[it.nameOff : it.nameOff+uint64(it.nameLen)]),
			}); err != nil {
				return out, err
			}
		}

		var inoItems []InodeRec
		for _, d := range srcDirs {
			if err := StreamInodesBucket(d, b, func(rec InodeRec) error {
				inoItems = append(inoItems, rec)
				return nil
			}); err != nil {
				return out, err
			}
		}
		slices.SortFunc(inoItems, func(a, b InodeRec) int {
			if a.Ino != b.Ino {
				return cmpU64(a.Ino, b.Ino)
			}
			return cmpU64(a.DiskOffset, b.DiskOffset)
		})
		for i, rec := range inoItems {
			if i > 0 && inoItems[i-1].Ino == rec.Ino && inoItems[i-1].DiskOffset == rec.DiskOffset {
				continue
			}
			if err := w.WriteInode(rec); err != nil {
				return out, err
			}
		}

		mergedJExt := make(map[uint64]JournalExtRec)
		for _, d := range srcDirs {
			jeMap, err := LoadJournalExtentsBucket(d, b, out.NumBuckets)
			if err != nil {
				return out, err
			}
			for ino, rec := range jeMap {
				if prev, ok := mergedJExt[ino]; !ok {
					mergedJExt[ino] = rec
				} else {
					mergedJExt[ino] = mergeJournalExtRec(prev, rec)
				}
			}
		}
		for _, rec := range mergedJExt {
			if err := w.WriteJournalExt(rec); err != nil {
				return out, err
			}
		}
	}

	if err := w.Flush(); err != nil {
		return out, err
	}
	return w.Manifest(), nil
}

func cmpU64(a, b uint64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func cmpU8(a, b uint8) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func cmpBytes(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// ParseUUIDString parses a standard hyphenated UUID string into xfsv5.UUID.
func ParseUUIDString(s string) (xfsv5.UUID, error) {
	var u xfsv5.UUID
	var parts [16]byte
	n, err := fmt.Sscanf(s,
		"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		&parts[0], &parts[1], &parts[2], &parts[3],
		&parts[4], &parts[5],
		&parts[6], &parts[7],
		&parts[8], &parts[9],
		&parts[10], &parts[11], &parts[12], &parts[13], &parts[14], &parts[15],
	)
	if err != nil || n != 16 {
		return u, fmt.Errorf("invalid UUID %q", s)
	}
	u = parts
	return u, nil
}
