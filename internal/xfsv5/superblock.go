// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package xfsv5

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	SuperblockMagic     uint32 = 0x58465342 // "XFSB"
	SuperblockCRCOffset        = 224
	SuperblockMinSize          = 264

	// sb_features_incompat flags
	FeatIncompatFType    uint32 = 1 << 0
	FeatIncompatSpinodes uint32 = 1 << 1
	FeatIncompatMetaUUID uint32 = 1 << 2
	FeatIncompatBigtime  uint32 = 1 << 3
	FeatIncompatNeedsRep uint32 = 1 << 4
	FeatIncompatNrext64  uint32 = 1 << 5
)

var (
	ErrNotXFS      = errors.New("not an XFS superblock")
	ErrNotXFSv5    = errors.New("XFS version is not v5 (v4 and older are unsupported)")
	ErrBadCRC      = errors.New("CRC32C verification failed")
	ErrTruncated   = errors.New("buffer too small")
	ErrInvalidData = errors.New("invalid XFS metadata")
)

// UUID is a 16-byte XFS filesystem UUID.
type UUID [16]byte

func (u UUID) String() string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// Superblock holds the parsed fields of an XFS v5 superblock.
type Superblock struct {
	Magic          uint32
	BlockSize      uint32
	DBlocks        uint64
	UUID           UUID
	MetaUUID       UUID
	LogStart       uint64
	RootIno        uint64
	AGBlocks       uint32
	AGCount        uint32
	LogBlocks      uint32
	VersionNum     uint16
	SectSize       uint16
	LogSectSize    uint16
	InodeSize      uint16
	InoPerBlock    uint16
	FName          string
	BlockLog       uint8
	SectLog        uint8
	InodeLog       uint8
	InoPerBlockLog uint8
	AGBlkLog       uint8
	DirBlkLog      uint8
	FeaturesCompat uint32
	FeaturesROComp uint32
	FeaturesIncomp uint32
	FeaturesLogInc uint32
	CRC            uint32
	CRCValid       bool
}

// DirBlockSize returns the directory block size in bytes.
func (sb *Superblock) DirBlockSize() uint32 {
	return sb.BlockSize << sb.DirBlkLog
}

// EffectiveLogSectSize returns the journal sector size in bytes (512 on 512/512e, 4096 on 4Kn).
func (sb *Superblock) EffectiveLogSectSize() uint64 {
	if sb.LogSectSize >= 512 && (sb.LogSectSize&(sb.LogSectSize-1)) == 0 {
		return uint64(sb.LogSectSize)
	}
	return 512
}

// EffectiveMetaUUID returns MetaUUID if FEAT_INCOMPAT_META_UUID is set, else UUID.
func (sb *Superblock) EffectiveMetaUUID() UUID {
	if sb.FeaturesIncomp&FeatIncompatMetaUUID != 0 {
		return sb.MetaUUID
	}
	return sb.UUID
}

// HasFType reports whether directory entries store 1-byte file type.
func (sb *Superblock) HasFType() bool {
	return sb.FeaturesIncomp&FeatIncompatFType != 0
}

// MaxIno returns the upper bound (exclusive) of possible inode numbers on this filesystem.
func (sb *Superblock) MaxIno() uint64 {
	shift := uint(sb.AGBlkLog) + uint(sb.InoPerBlockLog)
	return uint64(sb.AGCount) << shift
}

// FSBToByteOffset converts an XFS fsblock (ag_no << agblklog | ag_blk) to byte offset on device.
func (sb *Superblock) FSBToByteOffset(fsb uint64) uint64 {
	agNo := fsb >> sb.AGBlkLog
	agBlk := fsb & ((uint64(1) << sb.AGBlkLog) - 1)
	return (agNo*uint64(sb.AGBlocks) + agBlk) * uint64(sb.BlockSize)
}

// InoToByteOffset converts a 64-bit XFS inode number to byte offset on device.
func (sb *Superblock) InoToByteOffset(ino uint64) uint64 {
	inoPerBlkMask := (uint64(1) << sb.InoPerBlockLog) - 1
	relIno := ino & inoPerBlkMask
	fsb := ino >> sb.InoPerBlockLog
	return sb.FSBToByteOffset(fsb) + relIno*uint64(sb.InodeSize)
}

// ParseSuperblock parses an XFS v5 superblock from buf (typically 512 or 4096 bytes).
func ParseSuperblock(buf []byte) (*Superblock, error) {
	if len(buf) < SuperblockMinSize {
		return nil, ErrTruncated
	}
	magic := binary.BigEndian.Uint32(buf[0:4])
	if magic != SuperblockMagic {
		return nil, ErrNotXFS
	}
	versionNum := binary.BigEndian.Uint16(buf[100:102])
	if (versionNum & 0x000f) != 5 {
		return nil, fmt.Errorf("%w: version=%d", ErrNotXFSv5, versionNum&0x000f)
	}

	sb := &Superblock{
		Magic:          magic,
		BlockSize:      binary.BigEndian.Uint32(buf[4:8]),
		DBlocks:        binary.BigEndian.Uint64(buf[8:16]),
		LogStart:       binary.BigEndian.Uint64(buf[48:56]),
		RootIno:        binary.BigEndian.Uint64(buf[56:64]),
		AGBlocks:       binary.BigEndian.Uint32(buf[84:88]),
		AGCount:        binary.BigEndian.Uint32(buf[88:92]),
		LogBlocks:      binary.BigEndian.Uint32(buf[96:100]),
		VersionNum:     versionNum,
		SectSize:       binary.BigEndian.Uint16(buf[102:104]),
		InodeSize:      binary.BigEndian.Uint16(buf[104:106]),
		InoPerBlock:    binary.BigEndian.Uint16(buf[106:108]),
		BlockLog:       buf[120],
		SectLog:        buf[121],
		InodeLog:       buf[122],
		InoPerBlockLog: buf[123],
		AGBlkLog:       buf[124],
		DirBlkLog:      buf[192],
		LogSectSize:    binary.BigEndian.Uint16(buf[194:196]),
		FeaturesCompat: binary.BigEndian.Uint32(buf[208:212]),
		FeaturesROComp: binary.BigEndian.Uint32(buf[212:216]),
		FeaturesIncomp: binary.BigEndian.Uint32(buf[216:220]),
		FeaturesLogInc: binary.BigEndian.Uint32(buf[220:224]),
		CRC:            binary.BigEndian.Uint32(buf[224:228]),
	}
	copy(sb.UUID[:], buf[32:48])
	copy(sb.MetaUUID[:], buf[248:264])

	// Trim trailing NUL bytes from volume label
	fname := buf[108:120]
	end := len(fname)
	for end > 0 && fname[end-1] == 0 {
		end--
	}
	sb.FName = string(fname[:end])

	// Basic sanity checks
	if sb.BlockSize < 512 || sb.BlockSize > 65536 || (sb.BlockSize&(sb.BlockSize-1)) != 0 {
		return nil, fmt.Errorf("%w: invalid blocksize %d", ErrInvalidData, sb.BlockSize)
	}
	if sb.InodeSize < 512 || sb.InodeSize > 2048 || (sb.InodeSize&(sb.InodeSize-1)) != 0 {
		return nil, fmt.Errorf("%w: invalid inodesize %d", ErrInvalidData, sb.InodeSize)
	}
	if sb.SectSize < 512 || int(sb.SectSize) > len(buf) {
		return nil, fmt.Errorf("%w: invalid sectsize %d (buf=%d)", ErrInvalidData, sb.SectSize, len(buf))
	}

	sb.CRCValid = VerifyCRC32C(buf[:sb.SectSize], SuperblockCRCOffset)
	return sb, nil
}
