// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"xfsv5_undelete/internal/restore"
	"xfsv5_undelete/internal/scanner"
	"xfsv5_undelete/internal/xfsv5"
)

// TestFullE2ERecoveryAfterAccidentalMkfs verifies the complete pipeline:
// 1. Format an XFS v5 image containing nested directories and real file payload
// 2. Accidentally reformat with mkfs.xfs -f -K -d agcount=2 (different AG geometry + new UUID)
// 3. Scan for the old UUID (recovering old AG geometry automatically from surviving backup superblock)
// 4. Run Stage 3 per-bucket Sort-Merge Join & restore filtered subtree
// 5. Verify restored file path and exact byte-for-byte payload match
func TestFullE2ERecoveryAfterAccidentalMkfs(t *testing.T) {
	if _, err := exec.LookPath("mkfs.xfs"); err != nil {
		t.Skip("mkfs.xfs not available")
	}

	tmpDir := t.TempDir()
	imgPath := filepath.Join(tmpDir, "disk.img")

	const expectedPayload = "package main\n\nfunc main() {\n\tprintln(\"recovered byte-for-byte after accidental mkfs.xfs!\")\n}\n"
	srcPayload := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(srcPayload, []byte(expectedPayload), 0644); err != nil {
		t.Fatal(err)
	}

	protoPath := filepath.Join(tmpDir, "proto")
	proto := "/\n0 0\nd--755 0 0\n"
	proto += "project d--755 0 0\n"
	proto += "  src d--755 0 0\n"
	proto += "    core d--755 0 0\n"
	proto += fmt.Sprintf("      main.go ---644 0 0 %s\n", srcPayload)
	proto += "    $\n"
	proto += "  $\n"
	proto += "$\n"
	proto += "$\n"
	if err := os.WriteFile(protoPath, []byte(proto), 0644); err != nil {
		t.Fatal(err)
	}

	f, err := os.Create(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(320 * 1024 * 1024); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	// Original XFS v5 (default 4 AGs)
	if out, err := exec.Command("mkfs.xfs", "-f", "-K", "-p", protoPath, imgPath).CombinedOutput(); err != nil {
		t.Fatalf("initial mkfs.xfs failed: %v\n%s", err, string(out))
	}

	// Capture original UUID before disaster
	imgFile, err := os.Open(imgPath)
	if err != nil {
		t.Fatal(err)
	}
	sbBuf := make([]byte, 4096)
	if _, err := imgFile.ReadAt(sbBuf, 0); err != nil {
		imgFile.Close()
		t.Fatal(err)
	}
	imgFile.Close()
	origSB, err := xfsv5.ParseSuperblock(sbBuf)
	if err != nil {
		t.Fatal(err)
	}
	origUUID := origSB.EffectiveMetaUUID()

	// DISASTER: Accidental mkfs.xfs with different AG count (-d agcount=2)
	if out, err := exec.Command("mkfs.xfs", "-f", "-K", "-d", "agcount=2", imgPath).CombinedOutput(); err != nil {
		t.Fatalf("reformat mkfs.xfs failed: %v\n%s", err, string(out))
	}

	// Stage 1: Parallel scan targeting old UUID
	packDir := filepath.Join(tmpDir, "scan_pack")
	m, err := scanner.Run(scanner.Options{
		DevicePath:  imgPath,
		OutputDir:   packDir,
		TargetUUID:  &origUUID,
		Workers:     4,
		NumBuckets:  16,
		ParseUnused: true,
	})
	if err != nil {
		t.Fatalf("scanner.Run failed: %v", err)
	}
	if m.AGBlocks != origSB.AGBlocks || m.AGBlkLog != origSB.AGBlkLog {
		t.Fatalf("expected exact AG geometry recovery: got (agblocks=%d agblklog=%d) want (%d %d)",
			m.AGBlocks, m.AGBlkLog, origSB.AGBlocks, origSB.AGBlkLog)
	}
	t.Logf("Recovered exact old geometry without any superblock: AGBlocks=%d AGBlkLog=%d",
		m.AGBlocks, m.AGBlkLog)

	// Stage 3: Bucket Sort-Merge Join + filtered restore
	outDir := filepath.Join(tmpDir, "restored")
	tsvPath := filepath.Join(tmpDir, "files.tsv")
	stats, err := restore.Run(restore.Options{
		PackDir:       packDir,
		DevicePath:    imgPath,
		OutDir:        outDir,
		ExportListTSV: tsvPath,
		FilterPrefix:  "subtrees/dir_128",
		MaxTier:       1,
	})
	if err != nil {
		t.Fatalf("restore.Run failed: %v", err)
	}
	t.Logf("Restore stats: %+v", stats)
	if stats.RestoredFiles != 1 || stats.FailedFiles != 0 {
		t.Fatalf("expected 1 restored file with 0 failures, got %+v", stats)
	}

	// Find restored main.go under outDir and verify exact bytes
	var restoredPath string
	err = filepath.Walk(outDir, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && filepath.Base(path) == "main.go" {
			restoredPath = path
		}
		return nil
	})
	if err != nil || restoredPath == "" {
		t.Fatalf("restored main.go not found under %s (err=%v)", outDir, err)
	}

	gotBytes, err := os.ReadFile(restoredPath)
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if string(gotBytes) != expectedPayload {
		t.Fatalf("restored payload mismatch:\ngot:  %q\nwant: %q", string(gotBytes), expectedPayload)
	}
	t.Logf("SUCCESS: restored %s (%d bytes) matches original byte-for-byte!", restoredPath, len(gotBytes))
}
