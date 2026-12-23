// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package xfsv5

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestJournalShortformRecovery(t *testing.T) {
	var uuid UUID
	copy(uuid[:], []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01})

	// Build a synthetic transaction payload containing:
	// 1) xfs_inode_log_format_t (56B LE): type=0x123b, fields=CORE|DDATA, ino=512, dsize=...
	// 2) xfs_log_dinode_t (176B LE): magic="IN", mode=S_IFDIR|0755, version=3, format=LOCAL
	// 3) Shortform dir data (BE): parent=128, entry="secret_deleted.txt" -> ino=999, ftype=REG
	var sf bytes.Buffer
	sf.WriteByte(1) // count = 1
	sf.WriteByte(0) // i8count = 0 (4-byte ino)
	var parent [4]byte
	binary.BigEndian.PutUint32(parent[:], 128)
	sf.Write(parent[:])
	// entry: namelen(1) + offset(2) + name + ftype(1) + ino(4)
	name := "secret_deleted.txt"
	sf.WriteByte(byte(len(name)))
	sf.Write([]byte{0x00, 0x60}) // offset
	sf.WriteString(name)
	sf.WriteByte(FTypeRegFile)
	var child [4]byte
	binary.BigEndian.PutUint32(child[:], 999)
	sf.Write(child[:])
	sfBytes := sf.Bytes()

	// xfs_inode_log_format_t (56B LE):
	//   [0..2) ilf_type=0x123b, [4..8) ilf_fields, [10..12) ilf_dsize (u16), [16..24) ilf_ino (u64)
	ilf := make([]byte, 56)
	binary.LittleEndian.PutUint16(ilf[0:2], XFSLogItemInode)
	binary.LittleEndian.PutUint32(ilf[4:8], XFSILogCore|XFSILogDData)
	binary.LittleEndian.PutUint16(ilf[10:12], uint16(len(sfBytes)))
	binary.LittleEndian.PutUint64(ilf[16:24], 512) // dir ino

	logDinode := make([]byte, 176)
	binary.LittleEndian.PutUint16(logDinode[0:2], DinodeMagic)
	binary.LittleEndian.PutUint16(logDinode[2:4], ModeDir|0755)
	logDinode[4] = DinodeVersionV5
	logDinode[5] = DinodeFmtLocal

	appendOp := func(dst *bytes.Buffer, opData []byte) {
		var opHdr [XLogOpHdrSize]byte
		binary.BigEndian.PutUint32(opHdr[0:4], 0xdeadbeef) // tid
		binary.BigEndian.PutUint32(opHdr[4:8], uint32(len(opData)))
		dst.Write(opHdr[:])
		dst.Write(opData)
	}

	var payload bytes.Buffer
	appendOp(&payload, ilf)
	appendOp(&payload, logDinode)
	appendOp(&payload, sfBytes)

	logRegion := BuildTestJournalRecord(uuid, 0x0000000100000002, payload.Bytes())

	var snaps []JournalDirSnapshot
	err := ScanJournal(bytes.NewReader(logRegion), 0, uint64(len(logRegion)), uuid, uuid, true, func(snap JournalDirSnapshot) error {
		snaps = append(snaps, snap)
		return nil
	})
	if err != nil {
		t.Fatalf("ScanJournal failed: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("expected 1 recovered journal snapshot, got %d", len(snaps))
	}
	s := snaps[0]
	if s.DirIno != 512 || s.ParentIno != 128 || len(s.Entries) != 1 {
		t.Fatalf("unexpected snapshot: %+v", s)
	}
	e := s.Entries[0]
	if e.Name != "secret_deleted.txt" || e.Ino != 999 || e.FType != FTypeRegFile {
		t.Fatalf("unexpected entry: %+v", e)
	}
}

func TestJournalEFILegacyFileRecovery(t *testing.T) {
	var uuid UUID
	copy(uuid[:], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c})

	// Simulate an rm transaction (same tid=0x11223344) deleting an older file (ino=8888):
	// 1) XFS_LI_INODE (0x123b) + XFS_ILOG_CORE with mode=0, size=0 (being freed)
	// 2) XFS_LI_EFI (0x1236, 64-bit format) freeing 2 extents: (startblk=500, len=10) and (startblk=900, len=4)
	ilf := make([]byte, 56)
	binary.LittleEndian.PutUint16(ilf[0:2], XFSLogItemInode)
	binary.LittleEndian.PutUint32(ilf[4:8], XFSILogCore)
	binary.LittleEndian.PutUint64(ilf[16:24], 8888)

	logDinode := make([]byte, 176)
	binary.LittleEndian.PutUint16(logDinode[0:2], DinodeMagic)
	binary.LittleEndian.PutUint16(logDinode[2:4], 0) // mode=0 (deleted)
	logDinode[4] = DinodeVersionV5
	logDinode[5] = DinodeFmtExtents

	// xfs_efi_log_format_64_t: 16B header + 2 * 16B extents = 48 bytes
	// xfs_bunmapi unmaps tail-to-head, so extent[0] is tail (blk 900, cnt 4) and extent[1] is head (blk 500, cnt 10).
	efi := make([]byte, 16+2*16)
	binary.LittleEndian.PutUint16(efi[0:2], XFSLogItemEFI)
	binary.LittleEndian.PutUint16(efi[2:4], 1)
	binary.LittleEndian.PutUint32(efi[4:8], 2) // 2 extents
	binary.LittleEndian.PutUint64(efi[8:16], 0x9999)
	binary.LittleEndian.PutUint64(efi[16:24], 900)
	binary.LittleEndian.PutUint32(efi[24:28], 4)
	binary.LittleEndian.PutUint64(efi[32:40], 500)
	binary.LittleEndian.PutUint32(efi[40:44], 10)

	var payload bytes.Buffer
	appendOp := func(opData []byte) {
		var opHdr [XLogOpHdrSize]byte
		binary.BigEndian.PutUint32(opHdr[0:4], 0x11223344) // shared tid
		binary.BigEndian.PutUint32(opHdr[4:8], uint32(len(opData)))
		payload.Write(opHdr[:])
		payload.Write(opData)
	}
	appendOp(ilf)
	appendOp(logDinode)
	appendOp(efi)

	logRegion := BuildTestJournalRecord(uuid, 0x0000000100000050, payload.Bytes())

	var files []JournalFileSnapshot
	err := ScanJournalFull(bytes.NewReader(logRegion), 0, uint64(len(logRegion)), XLogSectorSize, uuid, uuid, true, nil, func(fs JournalFileSnapshot) error {
		files = append(files, fs)
		return nil
	})
	if err != nil {
		t.Fatalf("ScanJournalFull failed: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("expected 1 EFI file snapshot, got %d", len(files))
	}
	got := files[0]
	if !got.FromEFI || got.Ino != 8888 || len(got.Extents) != 2 {
		t.Fatalf("unexpected EFI snapshot: %+v", got)
	}
	if got.Extents[0].StartBlock != 500 || got.Extents[0].BlockCount != 10 || got.Extents[0].StartOff != 0 ||
		got.Extents[1].StartBlock != 900 || got.Extents[1].BlockCount != 4 || got.Extents[1].StartOff != 10 {
		t.Fatalf("unexpected EFI extents: %+v", got.Extents)
	}

	// Also verify real 4Kn (sb_logsectsize=4096) on-disk layout:
	// header is 512B, payload immediately follows at +512 within the same 4096B sector,
	// and total record length is rounded up to 4096B before the next record header.
	rec1 := make([]byte, 4096)
	copy(rec1, logRegion)
	rec2 := make([]byte, 4096)
	copy(rec2, BuildTestJournalRecord(uuid, 0x0000000100000060, payload.Bytes()))
	log4k := append(rec1, rec2...)

	var files4k []JournalFileSnapshot
	if err := ScanJournalFull(bytes.NewReader(log4k), 0, uint64(len(log4k)), 4096, uuid, uuid, true, nil, func(fs JournalFileSnapshot) error {
		files4k = append(files4k, fs)
		return nil
	}); err != nil {
		t.Fatalf("ScanJournalFull(4Kn) failed: %v", err)
	}
	if len(files4k) != 2 || files4k[0].Ino != 8888 || files4k[1].Ino != 8888 || len(files4k[0].Extents) != 2 {
		t.Fatalf("expected 2 EFI snapshots on 4Kn log, got %+v", files4k)
	}

	// Verify torn wrap-around cycle mismatch is rejected
	torn := make([]byte, len(logRegion))
	copy(torn, logRegion)
	binary.BigEndian.PutUint32(torn[512:516], 999) // mismatch against h_cycle=1
	var tornFiles []JournalFileSnapshot
	if err := ScanJournalFull(bytes.NewReader(torn), 0, uint64(len(torn)), XLogSectorSize, uuid, uuid, true, nil, func(fs JournalFileSnapshot) error {
		tornFiles = append(tornFiles, fs)
		return nil
	}); err != nil {
		t.Fatalf("ScanJournalFull(torn) failed: %v", err)
	}
	if len(tornFiles) != 0 {
		t.Fatalf("expected torn cycle record to be rejected, got %d snapshots", len(tornFiles))
	}

	// Verify > 32 KiB v2 log record with extended cycle_data header (xlog_rec_ext_header_t, 260B in CRC)
	largePayload := make([]byte, 40*1024) // 80 sectors -> 1 primary + 1 extended header sector
	copy(largePayload, payload.Bytes())
	largeRec := BuildTestJournalRecord(uuid, 0x0000000100000090, largePayload)
	var largeFiles []JournalFileSnapshot
	if err := ScanJournalFull(bytes.NewReader(largeRec), 0, uint64(len(largeRec)), XLogSectorSize, uuid, uuid, true, nil, func(fs JournalFileSnapshot) error {
		largeFiles = append(largeFiles, fs)
		return nil
	}); err != nil {
		t.Fatalf("ScanJournalFull(>32KiB) failed: %v", err)
	}
	if len(largeFiles) != 1 || largeFiles[0].Ino != 8888 {
		t.Fatalf("expected 1 EFI snapshot from >32KiB ext-header record, got %+v", largeFiles)
	}

	// Corrupt 1 byte inside the extended header's 260B area -> CRC must reject
	badExt := make([]byte, len(largeRec))
	copy(badExt, largeRec)
	badExt[XLogSectorSize+10] ^= 0xff
	var badExtFiles []JournalFileSnapshot
	_ = ScanJournalFull(bytes.NewReader(badExt), 0, uint64(len(badExt)), XLogSectorSize, uuid, uuid, true, nil, func(fs JournalFileSnapshot) error {
		badExtFiles = append(badExtFiles, fs)
		return nil
	})
	if len(badExtFiles) != 0 {
		t.Fatalf("expected corrupted ext-header CRC to be rejected, got %d snapshots", len(badExtFiles))
	}
}
