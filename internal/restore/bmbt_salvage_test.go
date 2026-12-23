// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"xfsv5_undelete/internal/restore"
	"xfsv5_undelete/internal/scanner"
	"xfsv5_undelete/internal/xfsv5"
)

// TestZeroedInodeStandaloneBMA3LeafSalvage proves that even when a fragmented large file's
// dinode has been completely wiped to zeros (no "IN" magic on disk), full-disk scanning of
// standalone BMA3 leaf blocks (bb_level==0) merges all leaves by bb_owner, attaches them back
// to the directory tree, and restores the fragmented file content intact without carving.
func TestZeroedInodeStandaloneBMA3LeafSalvage(t *testing.T) {
	tmpDir := t.TempDir()
	imgPath := filepath.Join(tmpDir, "bma3_zeroed_ino.img")

	const (
		blkSize = 4096
		imgSize = 256 * blkSize // 1 MiB
		rootIno = 128
		fileIno = 777
	)
	img := make([]byte, imgSize)

	var uuid xfsv5.UUID
	copy(uuid[:], []byte{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc})

	// 1. Write valid XFS v5 Superblock at block 0
	sb := img[0:512]
	binary.BigEndian.PutUint32(sb[0:4], xfsv5.SuperblockMagic)
	binary.BigEndian.PutUint32(sb[4:8], blkSize)
	binary.BigEndian.PutUint64(sb[8:16], 256)
	copy(sb[32:48], uuid[:])
	binary.BigEndian.PutUint64(sb[56:64], rootIno)
	binary.BigEndian.PutUint32(sb[84:88], 256) // agblocks
	binary.BigEndian.PutUint32(sb[88:92], 1)   // agcount
	binary.BigEndian.PutUint16(sb[100:102], 5) // version 5
	binary.BigEndian.PutUint16(sb[102:104], 512)
	binary.BigEndian.PutUint16(sb[104:106], 512)
	binary.BigEndian.PutUint16(sb[106:108], 8)
	sb[120] = 12 // blocklog
	sb[121] = 9  // sectlog
	sb[122] = 9  // inodelog
	sb[123] = 3  // inopblog
	sb[124] = 8  // agblklog
	binary.BigEndian.PutUint32(sb[216:220], xfsv5.FeatIncompatFType)
	sbCRC := xfsv5.ComputeCRC32C(sb, xfsv5.SuperblockCRCOffset)
	binary.BigEndian.PutUint32(sb[xfsv5.SuperblockCRCOffset:xfsv5.SuperblockCRCOffset+4], sbCRC)

	// 2. Write a valid XDD3 directory block at block 5 (owner = rootIno) containing "huge_db.sqlite" -> ino=777
	dirBlk := img[5*blkSize : 6*blkSize]
	binary.BigEndian.PutUint32(dirBlk[0:4], xfsv5.Dir3DataMagic)
	binary.BigEndian.PutUint64(dirBlk[8:16], uint64(5*blkSize/512))
	copy(dirBlk[24:40], uuid[:])
	binary.BigEndian.PutUint64(dirBlk[40:48], rootIno)
	pos := 64
	name := "huge_db.sqlite"
	binary.BigEndian.PutUint64(dirBlk[pos:pos+8], fileIno)
	dirBlk[pos+8] = byte(len(name))
	copy(dirBlk[pos+9:pos+9+len(name)], name)
	dirBlk[pos+9+len(name)] = xfsv5.FTypeRegFile
	entryLen := (8 + 1 + len(name) + 1 + 2 + 7) &^ 7
	binary.BigEndian.PutUint16(dirBlk[pos+entryLen-2:pos+entryLen], uint16(pos))
	remPos := pos + entryLen
	binary.BigEndian.PutUint16(dirBlk[remPos:remPos+2], xfsv5.Dir2FreeTag)
	binary.BigEndian.PutUint16(dirBlk[remPos+2:remPos+4], uint16(blkSize-remPos))
	dirCRC := xfsv5.ComputeCRC32C(dirBlk, xfsv5.Dir3CRCOffset)
	binary.BigEndian.PutUint32(dirBlk[xfsv5.Dir3CRCOffset:xfsv5.Dir3CRCOffset+4], dirCRC)

	// Notice: NO dinode "IN" is written for fileIno=777 (simulates completely zeroed dinode!)

	// 3. Write two fragmented payload blocks at block 20 and block 25
	part1 := bytes.Repeat([]byte("A"), blkSize)
	part2 := bytes.Repeat([]byte("B"), blkSize)
	copy(img[20*blkSize:21*blkSize], part1)
	copy(img[25*blkSize:26*blkSize], part2)

	// 4. Write TWO separate standalone BMA3 leaf blocks (at block 10 and block 12) owned by fileIno=777
	encodeRec := func(startOff, startBlk uint64, cnt uint32) (uint64, uint64) {
		l0 := (startOff << 9) | ((startBlk >> 43) & 0x1ff)
		l1 := ((startBlk & ((1 << 43) - 1)) << 21) | uint64(cnt)
		return l0, l1
	}
	writeBMA3Leaf := func(blkIdx uint64, startOff, dataBlk uint64, cnt uint32) {
		b := img[blkIdx*blkSize : (blkIdx+1)*blkSize]
		binary.BigEndian.PutUint32(b[0:4], xfsv5.BMBT3Magic)
		binary.BigEndian.PutUint16(b[4:6], 0) // level 0 = leaf
		binary.BigEndian.PutUint16(b[6:8], 1) // 1 record in this leaf
		binary.BigEndian.PutUint64(b[24:32], blkIdx*blkSize/512)
		copy(b[40:56], uuid[:])
		binary.BigEndian.PutUint64(b[56:64], fileIno)
		l0, l1 := encodeRec(startOff, dataBlk, cnt)
		binary.BigEndian.PutUint64(b[72:80], l0)
		binary.BigEndian.PutUint64(b[80:88], l1)
		crc := xfsv5.ComputeCRC32C(b, xfsv5.BMBT3CRCOffset)
		binary.BigEndian.PutUint32(b[xfsv5.BMBT3CRCOffset:xfsv5.BMBT3CRCOffset+4], crc)
	}
	// Intentionally put logical block 1 before logical block 0 on disk to test StartOff sorting!
	writeBMA3Leaf(10, 1, 25, 1)
	writeBMA3Leaf(12, 0, 20, 1)

	if err := os.WriteFile(imgPath, img, 0644); err != nil {
		t.Fatal(err)
	}

	// 5. Full scan (no journal) -> restore
	packDir := filepath.Join(tmpDir, "pack")
	if _, err := scanner.Run(scanner.Options{
		DevicePath:  imgPath,
		OutputDir:   packDir,
		Workers:     1,
		NumBuckets:  4,
		ScanJournal: false,
		ParseUnused: true,
	}); err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}

	outDir := filepath.Join(tmpDir, "restored")
	stats, err := restore.Run(restore.Options{
		PackDir:    packDir,
		DevicePath: imgPath,
		OutDir:     outDir,
		MaxTier:    1,
	})
	if err != nil {
		t.Fatalf("restore.Run failed: %v", err)
	}
	if stats.RestoredFiles != 1 || stats.BytesRestored != 2*blkSize {
		t.Fatalf("expected 1 restored 8192B file from standalone BMA3 leaves, got %+v", stats)
	}

	got, err := os.ReadFile(filepath.Join(outDir, "huge_db.sqlite"))
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	want := append(part1, part2...)
	if !bytes.Equal(got, want) {
		t.Fatalf("restored fragmented payload mismatch (len=%d)", len(got))
	}
}

// TestResidualBTreeRootInDeletedInode verifies ParseResidualBTreeExtents on a deleted inode
// (mode=0, size=0, nextents=0, format=BTREE) whose data fork still holds xfs_bmdr_block_t
// pointing to 2 BMA3 leaf blocks (one intact, one overwritten/corrupted -> best-effort salvage).
func TestResidualBTreeRootInDeletedInode(t *testing.T) {
	const (
		blkSize = 4096
		fileIno = 888
	)
	img := make([]byte, 64*blkSize)
	var uuid xfsv5.UUID
	copy(uuid[:], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})

	// Build a deleted v5 dinode (512B) with Format=BTREE and residual bmdr root pointing to fsb=10 (intact) & fsb=11 (corrupted)
	ibuf := make([]byte, 512)
	binary.BigEndian.PutUint16(ibuf[0:2], xfsv5.DinodeMagic)
	binary.BigEndian.PutUint16(ibuf[2:4], 0) // deleted
	ibuf[4] = xfsv5.DinodeVersionV5
	ibuf[5] = xfsv5.DinodeFmtBTree
	binary.BigEndian.PutUint64(ibuf[152:160], fileIno)
	copy(ibuf[160:176], uuid[:])

	// Data fork [176:512] = 336 bytes -> maxRecs = (336 - 4) / 16 = 20, ptrOff = 4 + 20*8 = 164
	fork := ibuf[176:512]
	binary.BigEndian.PutUint16(fork[0:2], 1) // bb_level = 1
	binary.BigEndian.PutUint16(fork[2:4], 2) // bb_numrecs = 2 pointers
	binary.BigEndian.PutUint64(fork[164:172], 10)
	binary.BigEndian.PutUint64(fork[172:180], 11) // block 11 stays all-zero (overwritten)
	crc := xfsv5.ComputeCRC32C(ibuf, xfsv5.DinodeCRCOffset)
	binary.BigEndian.PutUint32(ibuf[xfsv5.DinodeCRCOffset:xfsv5.DinodeCRCOffset+4], crc)

	// Write intact BMA3 leaf at fsb=10 with 1 extent: startoff=0, startblk=30, cnt=2
	b := img[10*blkSize : 11*blkSize]
	binary.BigEndian.PutUint32(b[0:4], xfsv5.BMBT3Magic)
	binary.BigEndian.PutUint16(b[4:6], 0) // level 0
	binary.BigEndian.PutUint16(b[6:8], 1) // 1 rec
	binary.BigEndian.PutUint64(b[24:32], 10*blkSize/512)
	copy(b[40:56], uuid[:])
	binary.BigEndian.PutUint64(b[56:64], fileIno)
	l0 := (uint64(30) >> 43) & 0x1ff
	l1 := ((uint64(30) & ((1 << 43) - 1)) << 21) | 2
	binary.BigEndian.PutUint64(b[72:80], l0)
	binary.BigEndian.PutUint64(b[80:88], l1)
	bCRC := xfsv5.ComputeCRC32C(b, xfsv5.BMBT3CRCOffset)
	binary.BigEndian.PutUint32(b[xfsv5.BMBT3CRCOffset:xfsv5.BMBT3CRCOffset+4], bCRC)

	d, err := xfsv5.ParseDinode(ibuf)
	if err != nil {
		t.Fatal(err)
	}
	exts := xfsv5.ParseResidualBTreeExtents(bytes.NewReader(img), ibuf, d, blkSize, 1, 64, 6, func(fsb uint64) uint64 {
		return fsb * blkSize
	})
	if len(exts) != 1 || exts[0].StartBlock != 30 || exts[0].BlockCount != 2 {
		t.Fatalf("expected 1 salvaged extent (blk=30, cnt=2) skipping overwritten sibling, got %+v", exts)
	}
}
