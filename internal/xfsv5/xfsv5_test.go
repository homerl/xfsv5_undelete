// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package xfsv5

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRealXFSv5ImageParsing(t *testing.T) {
	if _, err := exec.LookPath("mkfs.xfs"); err != nil {
		t.Skip("mkfs.xfs not available, skipping real image test")
	}

	tmpDir := t.TempDir()
	imgPath := filepath.Join(tmpDir, "test_v5.img")

	// Create a sample payload file to embed via protofile
	sampleContent := "hello xfsv5_undelete real extent payload!\n"
	sampleFile := filepath.Join(tmpDir, "hello.txt")
	if err := os.WriteFile(sampleFile, []byte(sampleContent), 0644); err != nil {
		t.Fatalf("write sample file: %v", err)
	}

	// Build an XFS protofile with:
	// - root dir (shortform or block)
	// - small_dir (shortform directory with 2 files)
	// - big_dir (40 files -> forces XDB3 / XDD3 directory data blocks)
	protoPath := filepath.Join(tmpDir, "proto")
	proto := "/\n0 0\nd--755 0 0\n"
	proto += "small_dir d--755 0 0\n"
	proto += fmt.Sprintf("  hello.txt ---644 0 0 %s\n", sampleFile)
	proto += fmt.Sprintf("  note.txt ---644 0 0 %s\n", sampleFile)
	proto += "$\n"
	proto += "big_dir d--755 0 0\n"
	for i := 0; i < 40; i++ {
		proto += fmt.Sprintf("  file_%03d_long_name_for_block_dir.txt ---644 0 0 %s\n", i, sampleFile)
	}
	proto += "$\n"
	proto += "$\n"

	if err := os.WriteFile(protoPath, []byte(proto), 0644); err != nil {
		t.Fatalf("write proto: %v", err)
	}

	// Create 320MB sparse image (modern mkfs.xfs requires >= 300MB) and format as XFS v5 with protofile
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatalf("create image: %v", err)
	}
	if err := f.Truncate(320 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatalf("truncate image: %v", err)
	}
	f.Close()

	cmd := exec.Command("mkfs.xfs", "-f", "-L", "TESTV5", "-p", protoPath, imgPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mkfs.xfs failed: %v\n%s", err, string(out))
	}

	img, err := os.Open(imgPath)
	if err != nil {
		t.Fatalf("open image: %v", err)
	}
	defer img.Close()

	// 1. Parse and verify Superblock
	sbBuf := make([]byte, 4096)
	if _, err := img.ReadAt(sbBuf, 0); err != nil {
		t.Fatalf("read superblock: %v", err)
	}
	sb, err := ParseSuperblock(sbBuf)
	if err != nil {
		t.Fatalf("ParseSuperblock failed: %v", err)
	}
	if !sb.CRCValid {
		t.Fatalf("expected valid superblock CRC32C")
	}
	if sb.FName != "TESTV5" {
		t.Fatalf("expected label TESTV5, got %q", sb.FName)
	}
	if !sb.HasFType() {
		t.Fatalf("expected XFS v5 to have ftype enabled")
	}
	t.Logf("Superblock OK: uuid=%s blocksize=%d inodesize=%d dirblk=%d rootino=%d agcount=%d agblocks=%d",
		sb.EffectiveMetaUUID(), sb.BlockSize, sb.InodeSize, sb.DirBlockSize(), sb.RootIno, sb.AGCount, sb.AGBlocks)

	// 2. Parse Root Inode and verify Shortform directory
	readInode := func(ino uint64) ([]byte, Dinode) {
		t.Helper()
		buf := make([]byte, sb.InodeSize)
		off := int64(sb.InoToByteOffset(ino))
		if _, err := img.ReadAt(buf, off); err != nil {
			t.Fatalf("read inode %d at offset %d: %v", ino, off, err)
		}
		d, err := ParseDinode(buf)
		if err != nil {
			t.Fatalf("ParseDinode(%d): %v", ino, err)
		}
		if !d.CRCValid {
			t.Fatalf("inode %d CRC invalid", ino)
		}
		if d.Ino != ino {
			t.Fatalf("inode di_ino mismatch: got %d want %d", d.Ino, ino)
		}
		if d.UUID != sb.EffectiveMetaUUID() {
			t.Fatalf("inode uuid mismatch: got %s want %s", d.UUID, sb.EffectiveMetaUUID())
		}
		return buf, d
	}

	rootBuf, rootInode := readInode(sb.RootIno)
	if !rootInode.IsDir() || rootInode.Format != DinodeFmtLocal {
		t.Fatalf("expected root to be shortform dir, mode=0x%x fmt=%d", rootInode.Mode, rootInode.Format)
	}
	rootSF, err := ParseShortformDir(rootBuf, rootInode, sb.HasFType())
	if err != nil {
		t.Fatalf("ParseShortformDir(root): %v", err)
	}
	if rootSF.ParentIno != sb.RootIno {
		t.Fatalf("root parent mismatch: got %d want %d", rootSF.ParentIno, sb.RootIno)
	}

	var smallDirIno, bigDirIno uint64
	for _, e := range rootSF.Entries {
		if e.Name == "small_dir" {
			smallDirIno = e.Ino
		}
		if e.Name == "big_dir" {
			bigDirIno = e.Ino
		}
	}
	if smallDirIno == 0 || bigDirIno == 0 {
		t.Fatalf("failed to find small_dir(%d) and big_dir(%d) in root entries: %+v", smallDirIno, bigDirIno, rootSF.Entries)
	}

	// 3. Verify small_dir (Shortform) and read hello.txt content via Extent
	smallBuf, smallInode := readInode(smallDirIno)
	smallSF, err := ParseShortformDir(smallBuf, smallInode, sb.HasFType())
	if err != nil {
		t.Fatalf("ParseShortformDir(small_dir): %v", err)
	}
	if smallSF.ParentIno != sb.RootIno {
		t.Fatalf("small_dir parent mismatch: got %d want %d", smallSF.ParentIno, sb.RootIno)
	}
	var helloIno uint64
	for _, e := range smallSF.Entries {
		if e.Name == "hello.txt" {
			helloIno = e.Ino
		}
	}
	if helloIno == 0 {
		t.Fatalf("hello.txt not found in small_dir")
	}

	helloBuf, helloInode := readInode(helloIno)
	if !helloInode.IsReg() || helloInode.Size != uint64(len(sampleContent)) {
		t.Fatalf("unexpected hello.txt inode: mode=0x%x size=%d", helloInode.Mode, helloInode.Size)
	}
	exts, err := ParseExtents(helloBuf, helloInode)
	if err != nil || len(exts) != 1 {
		t.Fatalf("ParseExtents(hello.txt): err=%v exts=%+v", err, exts)
	}
	dataBuf := make([]byte, helloInode.Size)
	dataOff := int64(sb.FSBToByteOffset(exts[0].StartBlock))
	if _, err := img.ReadAt(dataBuf, dataOff); err != nil {
		t.Fatalf("read hello.txt extent: %v", err)
	}
	if string(dataBuf) != sampleContent {
		t.Fatalf("hello.txt content mismatch: got %q want %q", string(dataBuf), sampleContent)
	}

	// 4. Verify big_dir (XDB3 / XDD3 directory data blocks)
	bigBuf, bigInode := readInode(bigDirIno)
	if !bigInode.IsDir() || bigInode.Format != DinodeFmtExtents {
		t.Fatalf("expected big_dir to be EXTENTS format, got %d", bigInode.Format)
	}
	bigExts, err := ParseExtents(bigBuf, bigInode)
	if err != nil || len(bigExts) == 0 {
		t.Fatalf("ParseExtents(big_dir): err=%v exts=%+v", err, bigExts)
	}

	dirBlkSize := int(sb.DirBlockSize())
	foundFiles := 0
	for _, ext := range bigExts {
		// Only inspect data blocks (logical block offset < leaf offset 32GB/blocksize)
		if ext.StartOff >= (1<<35)/uint64(sb.BlockSize) {
			continue
		}
		blocksPerDirBlk := uint32(1 << sb.DirBlkLog)
		for b := uint32(0); b+blocksPerDirBlk <= ext.BlockCount; b += blocksPerDirBlk {
			blkOff := int64(sb.FSBToByteOffset(ext.StartBlock + uint64(b)))
			blkBuf := make([]byte, dirBlkSize)
			if _, err := img.ReadAt(blkBuf, blkOff); err != nil {
				t.Fatalf("read dir block: %v", err)
			}
			db, err := ParseDir3Block(blkBuf, sb.HasFType(), true)
			if err != nil {
				t.Fatalf("ParseDir3Block at off %d: %v", blkOff, err)
			}
			if !db.CRCValid {
				t.Fatalf("dir block CRC invalid at off %d", blkOff)
			}
			if db.Owner != bigDirIno {
				t.Fatalf("dir block owner mismatch: got %d want %d", db.Owner, bigDirIno)
			}
			if db.BlkNo != uint64(blkOff/512) {
				t.Fatalf("dir block blkno mismatch: got %d want %d", db.BlkNo, blkOff/512)
			}
			if db.UUID != sb.EffectiveMetaUUID() {
				t.Fatalf("dir block uuid mismatch")
			}
			if b == 0 && ext.StartOff == 0 {
				if db.DotIno != bigDirIno || db.DotDotIno != sb.RootIno {
					t.Fatalf("dot/dotdot mismatch: .=%d ..=%d", db.DotIno, db.DotDotIno)
				}
			}
			foundFiles += len(db.Entries)
		}
	}
	if foundFiles != 40 {
		t.Fatalf("expected 40 entries in big_dir, got %d", foundFiles)
	}
	t.Logf("big_dir OK: parsed all %d entries with valid CRC32C, blkno, uuid, owner", foundFiles)
}

func TestParseUnusedDirEntry(t *testing.T) {
	// Construct a synthetic XDD3 block with one active entry and one 0xffff deleted entry
	buf := make([]byte, 4096)
	binary.BigEndian.PutUint32(buf[0:4], Dir3DataMagic)
	binary.BigEndian.PutUint64(buf[8:16], 100)
	binary.BigEndian.PutUint64(buf[40:48], 128) // owner = 128

	// Simulate a deleted entry at offset 64 (entry size = roundup8(8+1+11+1+2) = 24, slot length = 32):
	// Original had ino = 0x00000001_00001234, name = "deleted.bin" (len 11), ftype = 1
	// unlink overwrote bytes [0..3] with 0xffff + 0x0020
	pos := 64
	binary.BigEndian.PutUint16(buf[pos:pos+2], Dir2FreeTag)
	binary.BigEndian.PutUint16(buf[pos+2:pos+4], 32)
	binary.BigEndian.PutUint32(buf[pos+4:pos+8], 0x00001234) // residual low 32 bits
	buf[pos+8] = 11                                          // namelen
	copy(buf[pos+9:pos+20], "deleted.bin")
	buf[pos+20] = FTypeRegFile
	binary.BigEndian.PutUint16(buf[pos+22:pos+24], uint16(pos)) // residual entry tag at minLen-2
	binary.BigEndian.PutUint16(buf[pos+30:pos+32], uint16(pos)) // free slot tag

	// Put remaining space as a single unused slot
	remPos := pos + 32
	remLen := len(buf) - remPos
	binary.BigEndian.PutUint16(buf[remPos:remPos+2], Dir2FreeTag)
	binary.BigEndian.PutUint16(buf[remPos+2:remPos+4], uint16(remLen))

	// Compute valid CRC (stored big-endian matching xfs_db)
	crc := ComputeCRC32C(buf, Dir3CRCOffset)
	binary.BigEndian.PutUint32(buf[Dir3CRCOffset:Dir3CRCOffset+4], crc)

	db, err := ParseDir3Block(buf, true, true)
	if err != nil {
		t.Fatalf("ParseDir3Block: %v", err)
	}
	if !db.CRCValid {
		t.Fatalf("expected valid CRC")
	}
	if len(db.Entries) != 1 {
		t.Fatalf("expected 1 recovered unused entry, got %d: %+v", len(db.Entries), db.Entries)
	}
	e := db.Entries[0]
	if !e.IsDeleted || e.Ino != 0x00001234 || e.Name != "deleted.bin" || e.FType != FTypeRegFile {
		t.Fatalf("unexpected recovered unused entry: %+v", e)
	}
}
