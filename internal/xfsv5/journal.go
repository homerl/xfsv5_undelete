// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package xfsv5

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
)

const (
	XLogHeaderMagic uint32 = 0xfeedbabe
	XLogSectorSize         = 512
	XLogOpHdrSize          = 12

	// xlog_rec_header_t offsets (Linux fs/xfs/libxfs/xfs_log_format.h):
	//   [0..4)    h_magicno
	//   [4..8)    h_cycle
	//   [8..12)   h_version
	//   [12..16)  h_len
	//   [16..24)  h_lsn
	//   [24..32)  h_tail_lsn
	//   [32..36)  h_crc
	//   [36..40)  h_prev_block
	//   [40..44)  h_num_logops
	//   [44..300) h_cycle_data[64] (64 * 4 bytes)
	//   [300..304) h_fmt (XLOG_FMT_LINUX_LE=2, XLOG_FMT_LINUX_BE=3)
	//   [304..320) h_fs_uuid (sb_uuid, NOT sb_meta_uuid)
	//   [320..324) h_size
	xlogCycleDataOffset = 44
	xlogCycleDataPerHdr = 64
	xlogFmtOffset       = 300
	xlogUUIDOffset      = 304

	// xlog_rec_ext_header_t offsets:
	//   [0..4)    xh_cycle
	//   [4..260)  xh_cycle_data[64]
	xlogExtCycleDataOffset = 4
	xlogExtCycleDataPerHdr = 64

	XLogFmtLinuxLE uint32 = 1
	XLogFmtLinuxBE uint32 = 2
	XLogFmtIrixBE  uint32 = 3

	// xlog_op_header_t.oh_flags bits (Linux fs/xfs/libxfs/xfs_log_format.h)
	XLogContinueTrans uint8 = 0x04
	XLogWasContTrans  uint8 = 0x08
	XLogEndTrans      uint8 = 0x10

	// Log item types
	XFSLogItemEFI   uint16 = 0x1236 // Extent Free Intent (freed extents during rm/truncate)
	XFSLogItemInode uint16 = 0x123b

	// xfs_inode_log_format ilf_fields flags
	XFSILogCore  uint32 = 0x001
	XFSILogDData uint32 = 0x002 // Inline data fork (Shortform directory or inline symlink)
	XFSILogDExt  uint32 = 0x004 // Direct extents array (bmbt_rec_t[])
)

// JournalDirSnapshot represents a historical directory snapshot recovered from the XFS Journal.
type JournalDirSnapshot struct {
	DirIno    uint64
	ParentIno uint64
	LSN       uint64
	Entries   []DirEntry
}

// JournalFileSnapshot represents a historical regular file's size and extents recovered from
// XFS_ILOG_DEXT (exact size + extents) or XFS_LI_EFI (freed extents from rm of an older file).
type JournalFileSnapshot struct {
	Ino      uint64
	Size     uint64 // Exact byte size for DEXT; 0 for EFI (caller computes block-aligned size from Extents)
	Mode     uint16
	UID      uint32
	GID      uint32
	MTimeSec int64
	LSN      uint64
	FromEFI  bool
	Extents  []Extent
}

// ParseShortformData parses raw big-endian Shortform directory bytes (as found in dinode data fork or XFS_ILOG_DDATA).
func ParseShortformData(fork []byte, hasFType bool) (*ShortformDir, error) {
	if len(fork) < 6 {
		return nil, ErrTruncated
	}
	count := int(fork[0])
	i8count := int(fork[1])
	inoSize := 4
	if i8count > 0 {
		inoSize = 8
	}
	pos := 2
	if pos+inoSize > len(fork) {
		return nil, ErrTruncated
	}
	var parentIno uint64
	if inoSize == 4 {
		parentIno = uint64(binary.BigEndian.Uint32(fork[pos : pos+4]))
	} else {
		parentIno = binary.BigEndian.Uint64(fork[pos : pos+8])
	}
	pos += inoSize

	sf := &ShortformDir{
		ParentIno: parentIno,
		Entries:   make([]DirEntry, 0, count),
	}
	ftypeSize := 0
	if hasFType {
		ftypeSize = 1
	}

	for i := 0; i < count; i++ {
		if pos+3 > len(fork) {
			break
		}
		nameLen := int(fork[pos])
		if nameLen == 0 {
			break
		}
		entryLen := 3 + nameLen + ftypeSize + inoSize
		if pos+entryLen > len(fork) {
			break
		}
		nameBytes := fork[pos+3 : pos+3+nameLen]
		validName := true
		for _, b := range nameBytes {
			if b == 0 || b == '/' {
				validName = false
				break
			}
		}
		if !validName {
			break
		}
		var ftype uint8
		if hasFType {
			ftype = fork[pos+3+nameLen]
			if ftype > FTypeSymlink {
				break
			}
		}
		inoPos := pos + 3 + nameLen + ftypeSize
		var childIno uint64
		if inoSize == 4 {
			childIno = uint64(binary.BigEndian.Uint32(fork[inoPos : inoPos+4]))
		} else {
			childIno = binary.BigEndian.Uint64(fork[inoPos : inoPos+8])
		}
		sf.Entries = append(sf.Entries, DirEntry{
			Ino:       childIno,
			Name:      string(nameBytes),
			FType:     ftype,
			IsDeleted: false,
		})
		pos += entryLen
	}
	return sf, nil
}

// ScanJournal scans the XFS v5 internal log region for historical directory snapshots (512B log sector).
func ScanJournal(
	r io.ReaderAt,
	logOffset uint64,
	logSize uint64,
	sbUUID UUID,
	metaUUID UUID,
	hasFType bool,
	fn func(snap JournalDirSnapshot) error,
) error {
	return ScanJournalFull(r, logOffset, logSize, XLogSectorSize, sbUUID, metaUUID, hasFType, fn, nil)
}

// ScanJournalFull scans the XFS v5 internal log region [logOffset, logOffset+logSize)
// supporting both 512B and 4Kn (logSectSize=4096) journal sectors, and invokes onDir for
// historical Shortform/Dir3 directory snapshots and onFile for historical regular file extents.
func ScanJournalFull(
	r io.ReaderAt,
	logOffset uint64,
	logSize uint64,
	logSectSize uint64,
	sbUUID UUID,
	metaUUID UUID,
	hasFType bool,
	onDir func(snap JournalDirSnapshot) error,
	onFile func(snap JournalFileSnapshot) error,
) error {
	return ScanJournalWithProgress(r, logOffset, logSize, logSectSize, sbUUID, metaUUID, hasFType, onDir, onFile, nil)
}

// ScanJournalWithProgress is like ScanJournalFull and additionally reports scanned byte progress via onProgress.
func ScanJournalWithProgress(
	r io.ReaderAt,
	logOffset uint64,
	logSize uint64,
	logSectSize uint64,
	sbUUID UUID,
	metaUUID UUID,
	hasFType bool,
	onDir func(snap JournalDirSnapshot) error,
	onFile func(snap JournalFileSnapshot) error,
	onProgress func(delta uint64),
) error {
	if logSectSize < XLogSectorSize || (logSectSize%XLogSectorSize) != 0 {
		logSectSize = XLogSectorSize
	}
	if logSize < logSectSize*2 {
		return nil
	}

	// Persist tid -> truncated inode across consecutive log records so INODE and EFI in adjacent records still correlate.
	tidTruncIno := make(map[uint32]uint64, 256)
	hdrBuf := make([]byte, XLogSectorSize)
	for pos := uint64(0); pos+logSectSize <= logSize; {
		if _, err := r.ReadAt(hdrBuf, int64(logOffset+pos)); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}

		if binary.BigEndian.Uint32(hdrBuf[0:4]) != XLogHeaderMagic {
			pos += logSectSize
			if onProgress != nil {
				onProgress(logSectSize)
			}
			continue
		}

		// Verify h_fs_uuid at offset 304..320 (kernel writes sb_uuid here)
		if !bytes.Equal(hdrBuf[xlogUUIDOffset:xlogUUIDOffset+16], sbUUID[:]) {
			pos += logSectSize
			if onProgress != nil {
				onProgress(logSectSize)
			}
			continue
		}

		hCycle := binary.BigEndian.Uint32(hdrBuf[4:8])
		version := binary.BigEndian.Uint32(hdrBuf[8:12])
		hLen := uint64(binary.BigEndian.Uint32(hdrBuf[12:16]))
		lsn := binary.BigEndian.Uint64(hdrBuf[16:24])
		hFmt := binary.BigEndian.Uint32(hdrBuf[xlogFmtOffset : xlogFmtOffset+4])
		if hCycle == 0 || hLen == 0 || hLen > 1024*1024 || (hLen%XLogSectorSize) != 0 {
			pos += logSectSize
			if onProgress != nil {
				onProgress(logSectSize)
			}
			continue
		}

		var byteOrder binary.ByteOrder = binary.LittleEndian
		if hFmt == XLogFmtLinuxBE || hFmt == XLogFmtIrixBE {
			byteOrder = binary.BigEndian
		}

		// Determine header 512B sector count (v2 logs > 32KB have extended cycle_data headers).
		// On both 512B and 4Kn (sb_logsectsize=4096) disks, the header is always hdrSectors*512B
		// and payload immediately follows at pos+hdrRawBytes; logSectSize only aligns the start
		// and total length of each log record.
		numDataSectors := int(hLen / XLogSectorSize)
		hdrSectors := uint64(1)
		if version == 2 && numDataSectors > xlogCycleDataPerHdr {
			extra := (numDataSectors - xlogCycleDataPerHdr + xlogExtCycleDataPerHdr - 1) / xlogExtCycleDataPerHdr
			hdrSectors += uint64(extra)
		}
		hdrRawBytes := hdrSectors * XLogSectorSize
		totalBytes := ((hdrRawBytes + hLen + logSectSize - 1) / logSectSize) * logSectSize
		if pos+hdrRawBytes+hLen > logSize {
			pos += logSectSize
			if onProgress != nil {
				onProgress(logSectSize)
			}
			continue
		}

		// Collect cycle_data array (original first 4 bytes of each 512B data sector)
		cycleData := make([][4]byte, numDataSectors)
		inlineCount := numDataSectors
		if inlineCount > xlogCycleDataPerHdr {
			inlineCount = xlogCycleDataPerHdr
		}
		for i := 0; i < inlineCount; i++ {
			copy(cycleData[i][:], hdrBuf[xlogCycleDataOffset+i*4:xlogCycleDataOffset+i*4+4])
		}
		var extBuf []byte
		if hdrSectors > 1 {
			extBuf = make([]byte, (hdrSectors-1)*XLogSectorSize)
			if _, err := r.ReadAt(extBuf, int64(logOffset+pos+XLogSectorSize)); err != nil {
				pos += logSectSize
				if onProgress != nil {
					onProgress(logSectSize)
				}
				continue
			}
			idx := xlogCycleDataPerHdr
			for s := uint64(0); s < hdrSectors-1 && idx < numDataSectors; s++ {
				base := s * XLogSectorSize
				for k := uint64(0); k < xlogExtCycleDataPerHdr && idx < numDataSectors; k++ {
					off := base + xlogExtCycleDataOffset + k*4
					copy(cycleData[idx][:], extBuf[off:off+4])
					idx++
				}
			}
		}

		// Read log record payload immediately following the 512B header(s)
		payload := make([]byte, hLen)
		if _, err := r.ReadAt(payload, int64(logOffset+pos+hdrRawBytes)); err != nil {
			pos += logSectSize
			if onProgress != nil {
				onProgress(logSectSize)
			}
			continue
		}

		// Verify xlog_rec_header_t h_crc (offset 32..36, __le32 Castagnoli CRC32C over header + ext headers + raw payload)
		if storedCRC := binary.LittleEndian.Uint32(hdrBuf[32:36]); storedCRC != 0 {
			if computeLogRecordCRC(hdrBuf, extBuf, payload) != storedCRC {
				pos += logSectSize
				if onProgress != nil {
					onProgress(logSectSize)
				}
				continue
			}
		}

		// Verify per-sector cycle consistency (reject torn wrap-around records where newer wrap overwrote part of payload)
		cycleValid := true
		for i := 0; i < numDataSectors; i++ {
			if binary.BigEndian.Uint32(payload[i*XLogSectorSize:i*XLogSectorSize+4]) != hCycle {
				cycleValid = false
				break
			}
		}
		if !cycleValid {
			pos += logSectSize
			if onProgress != nil {
				onProgress(logSectSize)
			}
			continue
		}

		// Restore original first 4 bytes of each 512B data sector from cycle_data
		for i := 0; i < numDataSectors; i++ {
			copy(payload[i*XLogSectorSize:i*XLogSectorSize+4], cycleData[i][:])
		}

		if len(tidTruncIno) > 65536 {
			clear(tidTruncIno)
		}
		if err := parseLogRecordOps(payload, lsn, byteOrder, metaUUID, hasFType, tidTruncIno, onDir, onFile); err != nil {
			return err
		}

		pos += totalBytes
		if onProgress != nil {
			onProgress(totalBytes)
		}
	}
	return nil
}

// parseLogRecordOps walks xlog_op_header_t records inside an unpacked log record payload
// and extracts historical Shortform directories (XFS_ILOG_DDATA), historical regular file
// extents (XFS_ILOG_DEXT), and Dir3 blocks.
func parseLogRecordOps(
	payload []byte,
	lsn uint64,
	bo binary.ByteOrder,
	metaUUID UUID,
	hasFType bool,
	tidTruncIno map[uint32]uint64,
	onDir func(snap JournalDirSnapshot) error,
	onFile func(snap JournalFileSnapshot) error,
) error {
	type pendingInode struct {
		tid         uint32
		ino         uint64
		expectCore  bool
		expectDData bool
		expectDExt  bool
		isShortDir  bool
		isRegFile   bool
		mode        uint16
		uid         uint32
		gid         uint32
		mtimeSec    int64
		size        uint64
		dsize       uint16
	}

	var curIno *pendingInode

	for off := 0; off+XLogOpHdrSize <= len(payload); {
		tid := binary.BigEndian.Uint32(payload[off : off+4])
		opLen := int(binary.BigEndian.Uint32(payload[off+4 : off+8]))
		opFlags := payload[off+9]
		off += XLogOpHdrSize
		if opLen < 0 || off+opLen > len(payload) {
			break
		}
		data := payload[off : off+opLen]
		off += opLen

		if opLen == 0 {
			continue
		}
		// Skip split op regions (both trailing CONTINUE_TRANS and leading WAS_CONT_TRANS) to prevent desync.
		if (opFlags & (XLogContinueTrans | XLogWasContTrans)) != 0 {
			curIno = nil
			continue
		}

		// Case 1: Continuation of a pending XFS_LI_INODE item
		if curIno != nil {
			if curIno.expectCore {
				curIno.expectCore = false
				if len(data) >= 64 && bo.Uint16(data[0:2]) == DinodeMagic {
					mode := bo.Uint16(data[2:4])
					format := data[5]
					curIno.mode = mode
					curIno.uid = bo.Uint32(data[8:12])
					curIno.gid = bo.Uint32(data[12:16])
					curIno.size = bo.Uint64(data[56:64])
					if len(data) >= 128 && (bo.Uint64(data[120:128])&DiFlag2Bigtime) != 0 {
						ns := bo.Uint64(data[40:48])
						curIno.mtimeSec = int64(ns/1_000_000_000) - bigtimeEpochOffset
					} else {
						curIno.mtimeSec = int64(int32(bo.Uint32(data[40:44])))
					}
					if (mode&ModeTypeMask) == ModeDir && format == DinodeFmtLocal {
						curIno.isShortDir = true
					}
					if (mode&ModeTypeMask) == ModeReg && format == DinodeFmtExtents {
						curIno.isRegFile = true
					}
					// If this inode is being unlinked/truncated (mode==0 or size==0 reg file), associate it with tid for EFI
					if mode == 0 || ((mode&ModeTypeMask) == ModeReg && curIno.size == 0) {
						tidTruncIno[curIno.tid] = curIno.ino
					}
				}
				if !curIno.expectDData && !curIno.expectDExt {
					curIno = nil
				}
				continue
			}
			if curIno.expectDData {
				p := curIno
				curIno = nil
				if onDir != nil && p.isShortDir && len(data) >= 6 {
					sfBuf := data
					if int(p.dsize) > 0 && int(p.dsize) <= len(data) {
						sfBuf = data[:p.dsize]
					}
					if sf, err := ParseShortformData(sfBuf, hasFType); err == nil && (len(sf.Entries) > 0 || sf.ParentIno != 0) {
						if err := onDir(JournalDirSnapshot{
							DirIno:    p.ino,
							ParentIno: sf.ParentIno,
							LSN:       lsn,
							Entries:   sf.Entries,
						}); err != nil {
							return err
						}
					}
				}
				continue
			}
			if curIno.expectDExt {
				p := curIno
				curIno = nil
				if onFile != nil && p.isRegFile && p.size > 0 && len(data) >= 16 {
					extBytes := data
					if int(p.dsize) > 0 && int(p.dsize) <= len(data) {
						extBytes = data[:p.dsize]
					}
					nExt := len(extBytes) / 16
					exts := make([]Extent, 0, nExt)
					for i := 0; i < nExt; i++ {
						l0 := binary.BigEndian.Uint64(extBytes[i*16 : i*16+8])
						l1 := binary.BigEndian.Uint64(extBytes[i*16+8 : i*16+16])
						e := DecodeBMBTRec(l0, l1)
						if e.BlockCount > 0 {
							exts = append(exts, e)
						}
					}
					if len(exts) > 0 {
						if err := onFile(JournalFileSnapshot{
							Ino:      p.ino,
							Size:     p.size,
							Mode:     p.mode,
							UID:      p.uid,
							GID:      p.gid,
							MTimeSec: p.mtimeSec,
							LSN:      lsn,
							Extents:  exts,
						}); err != nil {
							return err
						}
					}
				}
				continue
			}
		}

		// Case 2: Start of a new XFS_LI_INODE (xfs_inode_log_format_t, 56 bytes, endianness per h_fmt):
		if opLen == 56 && bo.Uint16(data[0:2]) == XFSLogItemInode {
			fields := bo.Uint32(data[4:8])
			dsize := bo.Uint16(data[10:12])
			ino := bo.Uint64(data[16:24])
			hasCore := (fields & XFSILogCore) != 0
			hasDData := (fields & XFSILogDData) != 0
			hasDExt := (fields & XFSILogDExt) != 0
			if ino != 0 && (hasCore || (hasDData && dsize >= 6) || (hasDExt && dsize >= 16)) {
				curIno = &pendingInode{
					tid:         tid,
					ino:         ino,
					expectCore:  hasCore,
					expectDData: hasDData && dsize >= 6,
					expectDExt:  hasDExt && !hasDData && dsize >= 16,
					dsize:       dsize,
				}
			}
			continue
		}

		// Case 2b: XFS_LI_EFI (0x1236) - Extent Free Intent emitted when rm/xfs_itruncate_extents frees blocks of an older file.
		// Attributes the freed (startblock, blockcount) extents back to the inode truncated in the same tid.
		if onFile != nil && opLen >= 28 && bo.Uint16(data[0:2]) == XFSLogItemEFI {
			if ownerIno, ok := tidTruncIno[tid]; ok && ownerIno != 0 {
				nexts := int(bo.Uint32(data[4:8]))
				stride := 0
				if nexts > 0 && opLen == 16+nexts*16 {
					stride = 16 // 64-bit xfs_efi_log_format_64_t
				} else if nexts > 0 && opLen == 16+nexts*12 {
					stride = 12 // 32-bit xfs_efi_log_format_32_t
				}
				if stride > 0 {
					// xfs_bunmapi unmaps extents from EOF towards logical offset 0, so multi-extent
					// EFI items list the tail extent first and logical offset 0 last; iterate in reverse.
					exts := make([]Extent, 0, nexts)
					var curLogicalOff uint64
					for i := nexts - 1; i >= 0; i-- {
						base := 16 + i*stride
						startBlk := bo.Uint64(data[base : base+8])
						blkCnt := bo.Uint32(data[base+8 : base+12])
						if blkCnt > 0 {
							exts = append(exts, Extent{
								StartOff:   curLogicalOff,
								StartBlock: startBlk,
								BlockCount: blkCnt,
							})
							curLogicalOff += uint64(blkCnt)
						}
					}
					if len(exts) > 0 {
						if err := onFile(JournalFileSnapshot{
							Ino:     ownerIno,
							Size:    0, // Exact byte tail unknown in EFI; caller uses block-aligned size
							LSN:     lsn,
							FromEFI: true,
							Extents: exts,
						}); err != nil {
							return err
						}
					}
				}
			}
			continue
		}

		// Case 3: Historical XDB3 / XDD3 directory block logged as a buffer region
		if onDir != nil && opLen >= Dir3HdrSize+16 {
			magic := binary.BigEndian.Uint32(data[0:4])
			if (magic == Dir3BlockMagic || magic == Dir3DataMagic) && bytes.Equal(data[24:40], metaUUID[:]) {
				if db, err := ParseDir3Block(data, hasFType, true); err == nil && db.Owner != 0 && len(db.Entries) > 0 {
					if err := onDir(JournalDirSnapshot{
						DirIno:    db.Owner,
						ParentIno: db.DotDotIno,
						LSN:       lsn,
						Entries:   db.Entries,
					}); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// BuildTestJournalRecord builds a synthetic v2 XFS log record using real kernel offsets,
// supporting both <= 32 KiB single-header and > 32 KiB multi-ext-header records.
func BuildTestJournalRecord(sbUUID UUID, lsn uint64, payload []byte) []byte {
	paddedLen := ((len(payload) + XLogSectorSize - 1) / XLogSectorSize) * XLogSectorSize
	if paddedLen == 0 {
		paddedLen = XLogSectorSize
	}
	data := make([]byte, paddedLen)
	copy(data, payload)

	numSectors := paddedLen / XLogSectorSize
	hdrSectors := 1
	if numSectors > xlogCycleDataPerHdr {
		hdrSectors += (numSectors - xlogCycleDataPerHdr + xlogExtCycleDataPerHdr - 1) / xlogExtCycleDataPerHdr
	}

	hdr := make([]byte, XLogSectorSize)
	binary.BigEndian.PutUint32(hdr[0:4], XLogHeaderMagic)
	binary.BigEndian.PutUint32(hdr[4:8], 1)  // h_cycle = 1
	binary.BigEndian.PutUint32(hdr[8:12], 2) // h_version = 2
	binary.BigEndian.PutUint32(hdr[12:16], uint32(paddedLen))
	binary.BigEndian.PutUint64(hdr[16:24], lsn)
	binary.BigEndian.PutUint32(hdr[xlogFmtOffset:xlogFmtOffset+4], XLogFmtLinuxLE)
	copy(hdr[xlogUUIDOffset:xlogUUIDOffset+16], sbUUID[:])

	var extHdr []byte
	if hdrSectors > 1 {
		extHdr = make([]byte, (hdrSectors-1)*XLogSectorSize)
		for s := 0; s < hdrSectors-1; s++ {
			binary.BigEndian.PutUint32(extHdr[s*XLogSectorSize:s*XLogSectorSize+4], 1) // xh_cycle = 1
		}
	}

	for i := 0; i < numSectors; i++ {
		if i < xlogCycleDataPerHdr {
			copy(hdr[xlogCycleDataOffset+i*4:xlogCycleDataOffset+i*4+4], data[i*XLogSectorSize:i*XLogSectorSize+4])
		} else {
			extIdx := i - xlogCycleDataPerHdr
			s := extIdx / xlogExtCycleDataPerHdr
			k := extIdx % xlogExtCycleDataPerHdr
			off := s*XLogSectorSize + xlogExtCycleDataOffset + k*4
			copy(extHdr[off:off+4], data[i*XLogSectorSize:i*XLogSectorSize+4])
		}
		binary.BigEndian.PutUint32(data[i*XLogSectorSize:i*XLogSectorSize+4], 1) // stomp cycle
	}
	binary.LittleEndian.PutUint32(hdr[32:36], computeLogRecordCRC(hdr, extHdr, data))

	out := make([]byte, 0, len(hdr)+len(extHdr)+len(data))
	out = append(out, hdr...)
	out = append(out, extHdr...)
	out = append(out, data...)
	return out
}

// computeLogRecordCRC computes the XFS v5 xlog_cksum (Castagnoli CRC32C):
//  1. sizeof(struct xlog_rec_header) = 328 bytes with h_crc (offset 32..36) zeroed
//  2. For v2 logs > 32 KiB, sizeof(struct xlog_rec_ext_header) = 260 bytes per 512B ext header sector
//  3. Raw on-disk payload before cycle_data restoration
func computeLogRecordCRC(hdr, extHdr, rawPayload []byte) uint32 {
	const (
		xlogRecHdrSize    = 328
		xlogRecExtHdrSize = 260 // xh_cycle (4B) + xh_cycle_data[64] (256B)
	)
	var zero [4]byte
	hEnd := xlogRecHdrSize
	if len(hdr) < hEnd {
		hEnd = len(hdr)
	}
	c := crc32.Update(0, castagnoliTable, hdr[:32])
	c = crc32.Update(c, castagnoliTable, zero[:])
	c = crc32.Update(c, castagnoliTable, hdr[36:hEnd])
	for s := 0; s+xlogRecExtHdrSize <= len(extHdr); s += XLogSectorSize {
		c = crc32.Update(c, castagnoliTable, extHdr[s:s+xlogRecExtHdrSize])
	}
	c = crc32.Update(c, castagnoliTable, rawPayload)
	return c
}

// String formats a compact summary of a recovered journal snapshot.
func (s JournalDirSnapshot) String() string {
	return fmt.Sprintf("dir=%d parent=%d lsn=0x%x entries=%d", s.DirIno, s.ParentIno, s.LSN, len(s.Entries))
}
