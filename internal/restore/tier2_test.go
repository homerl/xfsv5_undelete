// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/xfsv5"
)

func TestTier2FourWayCrossVerification(t *testing.T) {
	tmpDir := t.TempDir()
	imgPath := filepath.Join(tmpDir, "fake_large.img")
	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(4 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}

	// Geometry: blockSize=4096, inodeSize=512 (inoPerBlkLog=3), agBlkLog=15 -> agShift=18
	// Parent dir is in AG 2 (ino = (2 << 18) | 128)
	// Two deleted candidates share the exact same low 32 bits (0x00001234) if we shift AG into high 32 bits:
	// Use agBlkLog=30 (agShift=33) to simulate a multi-TB >32-bit inode filesystem.
	m := pack.Manifest{
		BlockSize: 4096,
		InodeSize: 512,
		AGBlocks:  1 << 29,
		AGBlkLog:  30,
	}
	agShift := uint(30 + 3) // 33

	dirIno := (uint64(2) << agShift) | 128
	candWrongIno := (uint64(5) << agShift) | 0x00001234 // AG 5 (different AG), PNG magic
	candRightIno := (uint64(2) << agShift) | 0x00001234 // AG 2 (same AG), PDF magic

	// Write two synthetic v5 dinodes & data blocks into fake_large.img
	writeFakeInodeAndData := func(inoOffset int64, dataBlk uint64, ino uint64, payload []byte) {
		ibuf := make([]byte, 512)
		binary.BigEndian.PutUint16(ibuf[0:2], xfsv5.DinodeMagic)
		binary.BigEndian.PutUint16(ibuf[2:4], 0) // deleted (Mode=0)
		ibuf[4] = xfsv5.DinodeVersionV5
		ibuf[5] = xfsv5.DinodeFmtExtents
		binary.BigEndian.PutUint64(ibuf[56:64], uint64(len(payload)))
		binary.BigEndian.PutUint32(ibuf[76:80], 1) // 1 extent
		binary.BigEndian.PutUint64(ibuf[152:160], ino)
		// Encode extent: startoff=0, startblock=dataBlk, blockcount=1
		l0 := (dataBlk >> 43) & 0x1ff
		l1 := ((dataBlk & ((1 << 43) - 1)) << 21) | 1
		binary.BigEndian.PutUint64(ibuf[176:184], l0)
		binary.BigEndian.PutUint64(ibuf[184:192], l1)
		crc := xfsv5.ComputeCRC32C(ibuf, xfsv5.DinodeCRCOffset)
		binary.BigEndian.PutUint32(ibuf[xfsv5.DinodeCRCOffset:xfsv5.DinodeCRCOffset+4], crc)

		if _, err := f.WriteAt(ibuf, inoOffset); err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt(payload, int64(dataBlk*4096)); err != nil {
			t.Fatal(err)
		}
	}

	writeFakeInodeAndData(4096, 10, candWrongIno, []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00})
	writeFakeInodeAndData(8192, 11, candRightIno, []byte("%PDF-1.7\n%recovered document\n"))

	fsbToOff := func(fsb uint64) uint64 { return fsb * 4096 }

	cands := []pack.InodeRec{
		{Ino: candWrongIno, DiskOffset: 4096, Size: 9, CTimeSec: 1700000000, Mode: 0, Format: xfsv5.DinodeFmtExtents},
		{Ino: candRightIno, DiskOffset: 8192, Size: 29, CTimeSec: 1700050010, Mode: 0, Format: xfsv5.DinodeFmtExtents},
	}

	edge := fileEdgeItem{
		FileIno: 0x00001234, // only low 32 bits survived 0xffff unlink
		DirIno:  dirIno,
		FType:   xfsv5.FTypeRegFile,
		Flags:   pack.EdgeFlagDeleted,
		Tier:    pack.Tier2Inferred,
	}

	inodeBuf := make([]byte, 512)
	got, ok := resolveTier2Low32(edge, "report_2026.pdf", cands, false, 1700050000, m, f, nil, fsbToOff, inodeBuf)
	if !ok {
		t.Fatalf("expected Tier 2 four-way verification to resolve candidate")
	}
	if got.Ino != candRightIno {
		t.Fatalf("resolved wrong candidate: got 0x%x want 0x%x", got.Ino, candRightIno)
	}
}

func TestUniqueDstPathBlocksSymlinkTraversal(t *testing.T) {
	outside := t.TempDir()
	outDir := t.TempDir()

	// Create a symlink inside outDir pointing outside outDir
	linkPath := filepath.Join(outDir, "escape")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatal(err)
	}

	dst, err := uniqueDstPath(outDir, "/escape/pwn.txt", 999)
	if err != nil {
		t.Fatalf("uniqueDstPath: %v", err)
	}
	if err := os.WriteFile(dst, []byte("safe"), 0644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// Verify nothing was written outside outDir
	if _, err := os.Stat(filepath.Join(outside, "pwn.txt")); err == nil {
		t.Fatalf("symlink traversal escaped outDir into %s!", outside)
	}
}

func TestIsMostlyTextShortNulPadded(t *testing.T) {
	// 40-byte config file padded with trailing NULs to 512B (deleted residual_fork / EFI)
	buf := make([]byte, 512)
	copy(buf, "server:\n  port: 8080\n  mode: production\n")
	if !isMostlyText(buf) {
		t.Fatalf("expected NUL-padded short text to be recognized as text")
	}
	if score := matchExtMagicScore("config.yaml", buf); score <= 0 {
		t.Fatalf("expected positive magic score for NUL-padded .yaml, got %d", score)
	}
	// Embedded NUL in middle must still be rejected as binary
	buf[10] = 0
	if isMostlyText(buf) {
		t.Fatalf("expected buffer with interior NUL to be rejected as binary")
	}
	// All-zero block must be rejected
	if isMostlyText(make([]byte, 512)) {
		t.Fatalf("expected all-zero buffer to be rejected")
	}
}
