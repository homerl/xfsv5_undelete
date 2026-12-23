// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package xfsv5

import (
	"encoding/binary"
	"fmt"
)

const (
	DinodeMagic     uint16 = 0x494e // "IN"
	DinodeVersionV5 uint8  = 3
	DinodeV5HdrSize        = 176
	DinodeCRCOffset        = 100

	// di_format values
	DinodeFmtDev     uint8 = 0
	DinodeFmtLocal   uint8 = 1 // Shortform dir or inline symlink
	DinodeFmtExtents uint8 = 2 // Direct bmbt_rec_t array
	DinodeFmtBTree   uint8 = 3 // BMBT root in data fork

	// di_flags2 bits
	DiFlag2Bigtime uint64 = 1 << 3
	DiFlag2Nrext64 uint64 = 1 << 4

	// POSIX file mode masks (S_IFMT)
	ModeTypeMask uint16 = 0xf000
	ModeFIFO     uint16 = 0x1000
	ModeChar     uint16 = 0x2000
	ModeDir      uint16 = 0x4000
	ModeBlock    uint16 = 0x6000
	ModeReg      uint16 = 0x8000
	ModeSymlink  uint16 = 0xa000
	ModeSock     uint16 = 0xc000

	// XFS directory entry ftype values
	FTypeUnknown uint8 = 0
	FTypeRegFile uint8 = 1
	FTypeDir     uint8 = 2
	FTypeChrDev  uint8 = 3
	FTypeBlkDev  uint8 = 4
	FTypeFIFO    uint8 = 5
	FTypeSock    uint8 = 6
	FTypeSymlink uint8 = 7

	// XFS bigtime epoch offset (1970-01-01 - 1901-12-13 20:45:52 = 2147483648s)
	bigtimeEpochOffset int64 = 2147483648
)

// Dinode represents a parsed XFS v5 (version 3) on-disk inode header.
// Kept pointer-free where possible for zero-GC-overhead scanning.
type Dinode struct {
	Mode      uint16
	Version   uint8
	Format    uint8
	UID       uint32
	GID       uint32
	NLink     uint32
	Size      uint64
	NBlocks   uint64
	NExtents  uint64
	ForkOff   uint8
	Flags     uint16
	Gen       uint32
	Flags2    uint64
	ATimeSec  int64
	MTimeSec  int64
	CTimeSec  int64
	CrTimeSec int64
	Ino       uint64
	UUID      UUID
	CRCValid  bool
}

func (d *Dinode) IsDeleted() bool { return d.Mode == 0 }
func (d *Dinode) IsDir() bool     { return (d.Mode & ModeTypeMask) == ModeDir }
func (d *Dinode) IsReg() bool     { return (d.Mode & ModeTypeMask) == ModeReg }
func (d *Dinode) IsSymlink() bool { return (d.Mode & ModeTypeMask) == ModeSymlink }

// DataForkRange returns the [start, end) byte range of the data fork inside an inode buffer.
func (d *Dinode) DataForkRange(inodeSize int) (int, int) {
	if inodeSize < DinodeV5HdrSize {
		return DinodeV5HdrSize, DinodeV5HdrSize
	}
	if d.ForkOff == 0 {
		return DinodeV5HdrSize, inodeSize
	}
	end := DinodeV5HdrSize + int(d.ForkOff)*8
	if end > inodeSize {
		end = inodeSize
	}
	return DinodeV5HdrSize, end
}

// ParseDinode parses an XFS v5 (version 3) dinode from buf (length = sb.InodeSize, typically 512).
func ParseDinode(buf []byte) (Dinode, error) {
	var d Dinode
	if len(buf) < DinodeV5HdrSize {
		return d, ErrTruncated
	}
	if binary.BigEndian.Uint16(buf[0:2]) != DinodeMagic {
		return d, ErrInvalidData
	}
	if buf[4] != DinodeVersionV5 {
		return d, ErrNotXFSv5
	}

	d.Mode = binary.BigEndian.Uint16(buf[2:4])
	d.Version = buf[4]
	d.Format = buf[5]
	d.UID = binary.BigEndian.Uint32(buf[8:12])
	d.GID = binary.BigEndian.Uint32(buf[12:16])
	d.NLink = binary.BigEndian.Uint32(buf[16:20])
	d.Size = binary.BigEndian.Uint64(buf[56:64])
	d.NBlocks = binary.BigEndian.Uint64(buf[64:72])
	d.ForkOff = buf[82]
	d.Flags = binary.BigEndian.Uint16(buf[90:92])
	d.Gen = binary.BigEndian.Uint32(buf[92:96])
	d.Flags2 = binary.BigEndian.Uint64(buf[120:128])

	if d.Flags2&DiFlag2Nrext64 != 0 {
		d.NExtents = binary.BigEndian.Uint64(buf[24:32])
	} else {
		d.NExtents = uint64(binary.BigEndian.Uint32(buf[76:80]))
	}

	bigtime := (d.Flags2 & DiFlag2Bigtime) != 0
	d.ATimeSec = decodeTimestampSec(buf[32:40], bigtime)
	d.MTimeSec = decodeTimestampSec(buf[40:48], bigtime)
	d.CTimeSec = decodeTimestampSec(buf[48:56], bigtime)
	d.CrTimeSec = decodeTimestampSec(buf[144:152], bigtime)

	d.Ino = binary.BigEndian.Uint64(buf[152:160])
	copy(d.UUID[:], buf[160:176])
	d.CRCValid = VerifyCRC32C(buf, DinodeCRCOffset)
	return d, nil
}

func decodeTimestampSec(b []byte, bigtime bool) int64 {
	if bigtime {
		ns := binary.BigEndian.Uint64(b[0:8])
		return int64(ns/1_000_000_000) - bigtimeEpochOffset
	}
	return int64(int32(binary.BigEndian.Uint32(b[0:4])))
}

// Extent represents a decoded 128-bit XFS bmbt_rec_t extent.
type Extent struct {
	StartOff   uint64 // Logical file block offset
	StartBlock uint64 // Physical fsblock number
	BlockCount uint32 // Number of contiguous blocks
	Unwritten  bool
}

// ParseExtents decodes direct extents from the data fork of a Format=EXTENTS inode.
func ParseExtents(inodeBuf []byte, d Dinode) ([]Extent, error) {
	if d.Format != DinodeFmtExtents {
		return nil, fmt.Errorf("%w: inode format is %d, not EXTENTS", ErrInvalidData, d.Format)
	}
	start, end := d.DataForkRange(len(inodeBuf))
	fork := inodeBuf[start:end]
	maxRecs := uint64(len(fork) / 16)
	count := d.NExtents
	if count > maxRecs {
		count = maxRecs
	}
	exts := make([]Extent, 0, count)
	for i := uint64(0); i < count; i++ {
		off := i * 16
		l0 := binary.BigEndian.Uint64(fork[off : off+8])
		l1 := binary.BigEndian.Uint64(fork[off+8 : off+16])
		exts = append(exts, DecodeBMBTRec(l0, l1))
	}
	return exts, nil
}

// DecodeBMBTRec unpacks a 128-bit XFS extent record.
func DecodeBMBTRec(l0, l1 uint64) Extent {
	return Extent{
		Unwritten:  (l0 >> 63) != 0,
		StartOff:   (l0 >> 9) & ((uint64(1) << 54) - 1),
		StartBlock: ((l0 & 0x1ff) << 43) | (l1 >> 21),
		BlockCount: uint32(l1 & ((uint64(1) << 21) - 1)),
	}
}

// ParseResidualExtents extracts untouched bmbt_rec_t extents from the data fork (offset 176+)
// of a deleted inode whose header fields (mode/size/nextents) were zeroed by xfs_inactive.
// Validates AG bounds and monotonic logical offsets to reject stale garbage bytes.
func ParseResidualExtents(inodeBuf []byte, d Dinode, agCount, agBlocks uint32, agBlkLog uint8) []Extent {
	if !d.IsDeleted() || d.Format != DinodeFmtExtents || agBlocks == 0 || agBlkLog == 0 {
		return nil
	}
	start, end := d.DataForkRange(len(inodeBuf))
	fork := inodeBuf[start:end]
	maxRecs := len(fork) / 16
	if maxRecs == 0 {
		return nil
	}

	agMask := (uint64(1) << agBlkLog) - 1
	var exts []Extent
	var prevEndOff uint64

	for i := 0; i < maxRecs; i++ {
		off := i * 16
		l0 := binary.BigEndian.Uint64(fork[off : off+8])
		l1 := binary.BigEndian.Uint64(fork[off+8 : off+16])
		if l0 == 0 && l1 == 0 {
			break
		}
		e := DecodeBMBTRec(l0, l1)
		if e.BlockCount == 0 || e.Unwritten {
			break
		}
		if len(exts) > 0 && e.StartOff < prevEndOff {
			break
		}
		agNo := e.StartBlock >> agBlkLog
		agBlk := e.StartBlock & agMask
		if (agCount > 0 && agNo >= uint64(agCount)) || agBlk+uint64(e.BlockCount) > uint64(agBlocks) {
			break
		}
		exts = append(exts, e)
		prevEndOff = e.StartOff + uint64(e.BlockCount)
	}
	return exts
}

// ShortformDir represents an inline (Format=LOCAL) directory inside an XFS v5 inode.
type ShortformDir struct {
	ParentIno uint64
	Entries   []DirEntry
}

// ParseShortformDir decodes an inline Shortform directory from an XFS v5 inode buffer.
// Delegates to ParseShortformData so dinode and journal parsing share identical validation.
func ParseShortformDir(inodeBuf []byte, d Dinode, hasFType bool) (*ShortformDir, error) {
	if !d.IsDir() || d.Format != DinodeFmtLocal {
		return nil, fmt.Errorf("%w: not a shortform directory", ErrInvalidData)
	}
	start, end := d.DataForkRange(len(inodeBuf))
	return ParseShortformData(inodeBuf[start:end], hasFType)
}
