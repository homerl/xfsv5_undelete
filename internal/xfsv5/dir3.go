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
	Dir3BlockMagic  uint32 = 0x58444233 // "XDB3" single-block directory
	Dir3DataMagic   uint32 = 0x58444433 // "XDD3" multi-block directory data block
	Dir3HdrSize            = 64
	Dir3CRCOffset          = 4
	Dir2FreeTag     uint16 = 0xffff
	Dir2BlockTailSz        = 8
)

// DirEntry represents a parsed directory entry (either active or carved from 0xffff unused space).
type DirEntry struct {
	Ino       uint64 // Full 64-bit inode for active entries; low 32-bit only when IsDeleted == true
	Name      string
	FType     uint8
	IsDeleted bool // True if recovered from a 0xffff unused slot (high 32 bits of Ino were overwritten)
	Offset    uint16
}

// Dir3Block represents a parsed XFS v5 directory data block (XDB3 or XDD3).
type Dir3Block struct {
	Magic     uint32
	BlkNo     uint64 // Physical 512-byte sector number
	LSN       uint64
	UUID      UUID
	Owner     uint64 // 64-bit inode number of the owning directory
	CRCValid  bool
	DotIno    uint64
	DotDotIno uint64
	Entries   []DirEntry
}

// ParseDir3Block parses an XDB3 or XDD3 directory block.
// If parseUnused is true, it also attempts to extract residual deleted entries from 0xffff slots.
func ParseDir3Block(buf []byte, hasFType bool, parseUnused bool) (*Dir3Block, error) {
	if len(buf) < Dir3HdrSize+16 {
		return nil, ErrTruncated
	}
	magic := binary.BigEndian.Uint32(buf[0:4])
	if magic != Dir3BlockMagic && magic != Dir3DataMagic {
		return nil, fmt.Errorf("%w: magic 0x%08x", ErrInvalidData, magic)
	}

	blk := &Dir3Block{
		Magic:    magic,
		BlkNo:    binary.BigEndian.Uint64(buf[8:16]),
		LSN:      binary.BigEndian.Uint64(buf[16:24]),
		Owner:    binary.BigEndian.Uint64(buf[40:48]),
		CRCValid: VerifyCRC32C(buf, Dir3CRCOffset),
	}
	copy(blk.UUID[:], buf[24:40])

	// Determine the end of the directory entry area.
	end := len(buf)
	if magic == Dir3BlockMagic {
		// XDB3 has a tail (count, stale) and leaf hash array at the end of the block.
		tailOff := len(buf) - Dir2BlockTailSz
		leafCount := binary.BigEndian.Uint32(buf[tailOff : tailOff+4])
		leafBytes := uint64(leafCount) * 8
		if leafBytes+Dir2BlockTailSz <= uint64(len(buf)-Dir3HdrSize) {
			end = len(buf) - Dir2BlockTailSz - int(leafBytes)
		}
	}

	pos := Dir3HdrSize
	for pos+8 <= end {
		tag16 := binary.BigEndian.Uint16(buf[pos : pos+2])
		if tag16 == Dir2FreeTag {
			// Unused slot: freetag(2) + length(2) + ... + tag(2)
			length := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
			if length < 8 || (length&7) != 0 || pos+length > end {
				break
			}
			if parseUnused && length >= 16 {
				if entry, ok := parseUnusedEntry(buf[pos:pos+length], uint16(pos), hasFType); ok {
					blk.Entries = append(blk.Entries, entry)
				}
			}
			pos += length
			continue
		}

		// Active entry: inumber(8) + namelen(1) + name(namelen) + ftype(0|1) + pad + tag(2)
		if pos+12 > end {
			break
		}
		ino := binary.BigEndian.Uint64(buf[pos : pos+8])
		nameLen := int(buf[pos+8])
		if nameLen == 0 {
			break
		}
		rawLen := 8 + 1 + nameLen + 2
		if hasFType {
			rawLen++
		}
		entryLen := (rawLen + 7) &^ 7
		if pos+entryLen > end {
			break
		}

		// Verify trailing tag equals entry offset (strong structural consistency check)
		entryTag := binary.BigEndian.Uint16(buf[pos+entryLen-2 : pos+entryLen])
		if entryTag != uint16(pos) {
			break
		}

		name := string(buf[pos+9 : pos+9+nameLen])
		var ftype uint8
		if hasFType {
			ftype = buf[pos+9+nameLen]
		}

		switch name {
		case ".":
			blk.DotIno = ino
		case "..":
			blk.DotDotIno = ino
		default:
			blk.Entries = append(blk.Entries, DirEntry{
				Ino:       ino,
				Name:      name,
				FType:     ftype,
				IsDeleted: false,
				Offset:    uint16(pos),
			})
		}
		pos += entryLen
	}

	return blk, nil
}

// parseUnusedEntry attempts to recover a residual deleted entry from a 0xffff unused slot.
// In XFS, unlink overwrites bytes [0..3] with freetag(0xffff) + length, leaving:
// [4..7] = low 32 bits of inumber, [8] = namelen, [9..9+namelen] = name, [9+namelen] = ftype.
func parseUnusedEntry(slot []byte, offset uint16, hasFType bool) (DirEntry, bool) {
	var e DirEntry
	if len(slot) < 16 {
		return e, false
	}
	lowIno := binary.BigEndian.Uint32(slot[4:8])
	nameLen := int(slot[8])
	if lowIno == 0 || nameLen == 0 || nameLen > 255 {
		return e, false
	}
	rawLen := 8 + 1 + nameLen + 2
	if hasFType {
		rawLen++
	}
	minLen := (rawLen + 7) &^ 7
	if minLen > len(slot) {
		return e, false
	}

	// Strong structural check: the residual trailing 2-byte tag at minLen-2 must equal the entry's block offset.
	// This filters out garbage bytes in coalesced free regions.
	trailingTag := binary.BigEndian.Uint16(slot[minLen-2 : minLen])
	if trailingTag != offset {
		return e, false
	}

	nameBytes := slot[9 : 9+nameLen]
	// Reject NUL or '/' characters which are illegal in POSIX filenames
	for _, b := range nameBytes {
		if b == 0 || b == '/' {
			return e, false
		}
	}
	var ftype uint8
	if hasFType {
		ftype = slot[9+nameLen]
		if ftype > FTypeSymlink {
			return e, false
		}
	}

	name := string(nameBytes)
	if name == "." || name == ".." {
		return e, false
	}
	return DirEntry{
		Ino:       uint64(lowIno),
		Name:      name,
		FType:     ftype,
		IsDeleted: true,
		Offset:    offset,
	}, true
}
