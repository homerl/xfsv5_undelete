// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package xfsv5

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	BMBT3Magic     uint32 = 0x424d4133 // "BMA3"
	BMBT3HdrSize          = 72
	BMBT3CRCOffset        = 64
	maxBMBTDepth          = 8
)

// FSBConverter maps an XFS fsblock number to a byte offset on the backing device.
type FSBConverter func(fsb uint64) uint64

// ReadAllExtents returns all extents for an inode (supports both Format=EXTENTS and Format=BTREE).
func ReadAllExtents(r io.ReaderAt, inodeBuf []byte, d Dinode, blockSize uint32, fsbToOff FSBConverter) ([]Extent, error) {
	switch d.Format {
	case DinodeFmtExtents:
		return ParseExtents(inodeBuf, d)
	case DinodeFmtBTree:
		return readBMBTExtents(r, inodeBuf, d, blockSize, fsbToOff)
	default:
		return nil, fmt.Errorf("%w: unsupported inode format %d for file extents", ErrInvalidData, d.Format)
	}
}

func readBMBTExtents(r io.ReaderAt, inodeBuf []byte, d Dinode, blockSize uint32, fsbToOff FSBConverter) ([]Extent, error) {
	start, end := d.DataForkRange(len(inodeBuf))
	fork := inodeBuf[start:end]
	if len(fork) < 20 {
		return nil, ErrTruncated
	}
	level := binary.BigEndian.Uint16(fork[0:2])
	numRecs := int(binary.BigEndian.Uint16(fork[2:4]))
	if level == 0 || level > maxBMBTDepth || numRecs == 0 {
		return nil, fmt.Errorf("%w: invalid bmdr root level=%d numrecs=%d", ErrInvalidData, level, numRecs)
	}

	maxRecs := (len(fork) - 4) / 16
	if numRecs > maxRecs {
		numRecs = maxRecs
	}
	ptrOff := 4 + maxRecs*8
	var out []Extent
	blkBuf := make([]byte, blockSize)

	for i := 0; i < numRecs; i++ {
		off := ptrOff + i*8
		if off+8 > len(fork) {
			break
		}
		childFSB := binary.BigEndian.Uint64(fork[off : off+8])
		if err := walkBMBTNode(r, childFSB, d.Ino, d.UUID, int(level)-1, blockSize, fsbToOff, blkBuf, &out); err != nil {
			return out, err
		}
	}
	return out, nil
}

func walkBMBTNode(
	r io.ReaderAt,
	fsb uint64,
	ownerIno uint64,
	uuid UUID,
	expectLevel int,
	blockSize uint32,
	fsbToOff FSBConverter,
	blkBuf []byte,
	out *[]Extent,
) error {
	if expectLevel < 0 {
		return fmt.Errorf("%w: bmbt depth exceeded", ErrInvalidData)
	}
	byteOff := fsbToOff(fsb)
	if _, err := r.ReadAt(blkBuf, int64(byteOff)); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(blkBuf[0:4]) != BMBT3Magic {
		return fmt.Errorf("%w: invalid BMA3 magic at fsb %d", ErrInvalidData, fsb)
	}
	level := int(binary.BigEndian.Uint16(blkBuf[4:6]))
	numRecs := int(binary.BigEndian.Uint16(blkBuf[6:8]))
	owner := binary.BigEndian.Uint64(blkBuf[56:64])
	if owner != ownerIno || level != expectLevel {
		return fmt.Errorf("%w: BMA3 mismatch owner=%d(want %d) level=%d(want %d)", ErrInvalidData, owner, ownerIno, level, expectLevel)
	}
	if !VerifyCRC32C(blkBuf, BMBT3CRCOffset) {
		return fmt.Errorf("%w: BMA3 CRC invalid at fsb %d", ErrBadCRC, fsb)
	}

	maxRecs := (int(blockSize) - BMBT3HdrSize) / 16
	if numRecs > maxRecs {
		numRecs = maxRecs
	}

	if level == 0 {
		for i := 0; i < numRecs; i++ {
			off := BMBT3HdrSize + i*16
			l0 := binary.BigEndian.Uint64(blkBuf[off : off+8])
			l1 := binary.BigEndian.Uint64(blkBuf[off+8 : off+16])
			*out = append(*out, DecodeBMBTRec(l0, l1))
		}
		return nil
	}

	// Internal node: copy child pointers before recursing because blkBuf is reused.
	ptrOff := BMBT3HdrSize + maxRecs*8
	children := make([]uint64, 0, numRecs)
	for i := 0; i < numRecs; i++ {
		off := ptrOff + i*8
		children = append(children, binary.BigEndian.Uint64(blkBuf[off:off+8]))
	}
	for _, childFSB := range children {
		if err := walkBMBTNode(r, childFSB, ownerIno, uuid, level-1, blockSize, fsbToOff, blkBuf, out); err != nil {
			return err
		}
	}
	return nil
}

// ParseBMBT3LeafBlock parses a standalone on-disk XFS v5 BMA3 leaf block (bb_level == 0)
// during full-disk scanning. Strongly verified by magic, level==0, physical blkno, UUID, and CRC32C.
// Returns (ownerIno, extents, true) even if the file's dinode itself was completely zeroed out!
func ParseBMBT3LeafBlock(buf []byte, expectedBlkNo uint64, expectedUUID UUID) (uint64, []Extent, bool) {
	if len(buf) < BMBT3HdrSize+16 {
		return 0, nil, false
	}
	if binary.BigEndian.Uint32(buf[0:4]) != BMBT3Magic {
		return 0, nil, false
	}
	if binary.BigEndian.Uint16(buf[4:6]) != 0 { // level must be 0 (leaf)
		return 0, nil, false
	}
	if binary.BigEndian.Uint64(buf[24:32]) != expectedBlkNo {
		return 0, nil, false
	}
	if !bytes.Equal(buf[40:56], expectedUUID[:]) {
		return 0, nil, false
	}
	ownerIno := binary.BigEndian.Uint64(buf[56:64])
	if ownerIno == 0 {
		return 0, nil, false
	}
	if !VerifyCRC32C(buf, BMBT3CRCOffset) {
		return 0, nil, false
	}

	numRecs := int(binary.BigEndian.Uint16(buf[6:8]))
	maxRecs := (len(buf) - BMBT3HdrSize) / 16
	if numRecs <= 0 || numRecs > maxRecs {
		return 0, nil, false
	}

	exts := make([]Extent, 0, numRecs)
	for i := 0; i < numRecs; i++ {
		off := BMBT3HdrSize + i*16
		l0 := binary.BigEndian.Uint64(buf[off : off+8])
		l1 := binary.BigEndian.Uint64(buf[off+8 : off+16])
		e := DecodeBMBTRec(l0, l1)
		if e.BlockCount > 0 && !e.Unwritten {
			exts = append(exts, e)
		}
	}
	if len(exts) == 0 {
		return 0, nil, false
	}
	return ownerIno, exts, true
}

// ParseResidualBTreeExtents salvages extents from a deleted inode's residual inline BMBT root
// (xfs_bmdr_block_t in data fork, which has no independent CRC) by walking its child BMA3 blocks
// (which DO carry full magic, owner==d.Ino, uuid, and CRC32C).
// Tolerates individual overwritten leaf blocks (skips damaged branches instead of aborting) and
// applies AG bounds + monotonic StartOff filtering on the resulting extents.
func ParseResidualBTreeExtents(
	r io.ReaderAt,
	inodeBuf []byte,
	d Dinode,
	blockSize uint32,
	agCount, agBlocks uint32,
	agBlkLog uint8,
	fsbToOff FSBConverter,
) []Extent {
	if !d.IsDeleted() || agBlocks == 0 || agBlkLog == 0 || blockSize < BMBT3HdrSize+16 {
		return nil
	}
	start, end := d.DataForkRange(len(inodeBuf))
	fork := inodeBuf[start:end]
	if len(fork) < 20 {
		return nil
	}
	level := binary.BigEndian.Uint16(fork[0:2])
	numRecs := int(binary.BigEndian.Uint16(fork[2:4]))
	if level == 0 || level > maxBMBTDepth || numRecs <= 0 {
		return nil
	}
	maxRecs := (len(fork) - 4) / 16
	if numRecs > maxRecs {
		numRecs = maxRecs
	}
	ptrOff := 4 + maxRecs*8
	blkBuf := make([]byte, blockSize)
	var raw []Extent

	for i := 0; i < numRecs; i++ {
		off := ptrOff + i*8
		if off+8 > len(fork) {
			break
		}
		childFSB := binary.BigEndian.Uint64(fork[off : off+8])
		// Tolerate individual overwritten child blocks; salvage all intact sibling leaves
		_ = walkBMBTNodeBestEffort(r, childFSB, d.Ino, d.UUID, int(level)-1, blockSize, agCount, agBlocks, agBlkLog, fsbToOff, blkBuf, &raw)
	}

	// Filter extracted extents with strict AG bounds + monotonic StartOff guard
	agMask := (uint64(1) << agBlkLog) - 1
	out := make([]Extent, 0, len(raw))
	var prevEnd uint64
	for _, e := range raw {
		if e.BlockCount == 0 || e.Unwritten {
			continue
		}
		if len(out) > 0 && e.StartOff < prevEnd {
			continue
		}
		agNo := e.StartBlock >> agBlkLog
		agBlk := e.StartBlock & agMask
		if (agCount > 0 && agNo >= uint64(agCount)) || agBlk+uint64(e.BlockCount) > uint64(agBlocks) {
			continue
		}
		out = append(out, e)
		prevEnd = e.StartOff + uint64(e.BlockCount)
	}
	return out
}

func walkBMBTNodeBestEffort(
	r io.ReaderAt,
	fsb uint64,
	ownerIno uint64,
	uuid UUID,
	expectLevel int,
	blockSize uint32,
	agCount, agBlocks uint32,
	agBlkLog uint8,
	fsbToOff FSBConverter,
	blkBuf []byte,
	out *[]Extent,
) error {
	if expectLevel < 0 {
		return nil
	}
	agMask := (uint64(1) << agBlkLog) - 1
	agNo := fsb >> agBlkLog
	agBlk := fsb & agMask
	if (agCount > 0 && agNo >= uint64(agCount)) || agBlk >= uint64(agBlocks) {
		return nil
	}
	byteOff := fsbToOff(fsb)
	if _, err := r.ReadAt(blkBuf, int64(byteOff)); err != nil {
		return nil
	}
	if binary.BigEndian.Uint32(blkBuf[0:4]) != BMBT3Magic {
		return nil
	}
	level := int(binary.BigEndian.Uint16(blkBuf[4:6]))
	numRecs := int(binary.BigEndian.Uint16(blkBuf[6:8]))
	owner := binary.BigEndian.Uint64(blkBuf[56:64])
	if owner != ownerIno || level != expectLevel || !bytes.Equal(blkBuf[40:56], uuid[:]) {
		return nil
	}
	if !VerifyCRC32C(blkBuf, BMBT3CRCOffset) {
		return nil
	}

	maxRecs := (int(blockSize) - BMBT3HdrSize) / 16
	if numRecs > maxRecs {
		numRecs = maxRecs
	}

	if level == 0 {
		for i := 0; i < numRecs; i++ {
			off := BMBT3HdrSize + i*16
			l0 := binary.BigEndian.Uint64(blkBuf[off : off+8])
			l1 := binary.BigEndian.Uint64(blkBuf[off+8 : off+16])
			*out = append(*out, DecodeBMBTRec(l0, l1))
		}
		return nil
	}

	ptrOff := BMBT3HdrSize + maxRecs*8
	children := make([]uint64, 0, numRecs)
	for i := 0; i < numRecs; i++ {
		off := ptrOff + i*8
		children = append(children, binary.BigEndian.Uint64(blkBuf[off:off+8]))
	}
	for _, childFSB := range children {
		_ = walkBMBTNodeBestEffort(r, childFSB, ownerIno, uuid, level-1, blockSize, agCount, agBlocks, agBlkLog, fsbToOff, blkBuf, out)
	}
	return nil
}
