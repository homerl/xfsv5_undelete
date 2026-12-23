// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xfsv5_undelete/internal/graph"
	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/scanner"
)

func TestStrictFilterAndUniqueDstPath(t *testing.T) {
	if !matchesFilter("/a/b", "/a/b") || !matchesFilter("/a/b/c.txt", "/a/b") {
		t.Fatalf("expected /a/b to match /a/b and /a/b/c.txt")
	}
	if matchesFilter("/x/a/b", "/a/b") || matchesFilter("/a/bc", "/a/b") {
		t.Fatalf("strict prefix filter must NOT match /x/a/b or /a/bc for /a/b")
	}
	if !matchesFilter("subtrees/dir_128/src/main.go", "subtrees/dir_128") {
		t.Fatalf("expected subtree prefix match")
	}

	tmpDir := t.TempDir()
	p1, err := uniqueDstPath(tmpDir, "/dir/dup.txt", 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p1, []byte("first"), 0644); err != nil {
		t.Fatal(err)
	}
	p2, err := uniqueDstPath(tmpDir, "/dir/dup.txt", 200)
	if err != nil {
		t.Fatal(err)
	}
	if p2 == p1 || filepath.Base(p2) != "ino_200__dup.txt" {
		t.Fatalf("expected collision-safe name ino_200__dup.txt, got %s", p2)
	}
}

func TestJournalEdgePriorityDoesNotOverrideActive(t *testing.T) {
	tmpDir := t.TempDir()
	packDir := filepath.Join(tmpDir, "pack")
	w, err := pack.CreateWriter(packDir, pack.Manifest{
		UUID:       "11111111-2222-3333-4444-555555555555",
		RootIno:    128,
		NumBuckets: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Historical Journal edge written FIRST (old name before mv)
	if err := w.WriteDirEdge(pack.DirEdgeRec{
		ParentIno: 128, DirIno: 500, Flags: pack.EdgeFlagJournal, Tier: pack.Tier1Certain, Name: "old_dir_name",
	}); err != nil {
		t.Fatal(err)
	}
	// Current on-disk active edge written SECOND (new name after mv)
	if err := w.WriteDirEdge(pack.DirEdgeRec{
		ParentIno: 128, DirIno: 500, Flags: 0, Tier: pack.Tier1Certain, Name: "new_dir_name",
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	skel, err := graph.Build(packDir)
	if err != nil {
		t.Fatal(err)
	}
	p, full := skel.ResolvePath(500)
	if !full || p != "/new_dir_name" {
		t.Fatalf("expected active name /new_dir_name to win over journal edge, got %q (full=%v)", p, full)
	}
}

func TestVerifyTargetDeviceUUIDRejectsWrongDisk(t *testing.T) {
	tmpDir := t.TempDir()
	packDir := filepath.Join(tmpDir, "pack")
	wrongDisk := filepath.Join(tmpDir, "wrong.img")

	f, err := os.Create(wrongDisk)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(64 * 1024); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	m := pack.Manifest{
		UUID:       "11111111-2222-3333-4444-555555555555",
		DeviceSize: 64 * 1024,
		BlockSize:  4096,
		InodeSize:  512,
		AGBlocks:   16,
		AGBlkLog:   4,
		NumBuckets: 4,
	}
	w, err := pack.CreateWriter(packDir, m)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteInode(pack.InodeRec{Ino: 128, DiskOffset: 4096, Size: 10, Mode: 0100644}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = Run(Options{
		PackDir:    packDir,
		DevicePath: wrongDisk,
		OutDir:     filepath.Join(tmpDir, "out"),
		MaxTier:    1,
	})
	if err == nil {
		t.Fatalf("expected UUID verification error when pointing restore at wrong disk of identical size")
	}
}

// TestRealImageFastJournalAndSymlinkRegression runs end-to-end regression on the real 20GB
// xfs_test_block image (if present in repo root), guarding:
//   - parallel -fast scan (AGI CRC/UUID + inobt + Journal)
//   - -fast rejecting -range and NOT recording [0, devSize)
//   - Journal resurrecting deleted 6-level Shortform dir (/tree/deep/a/b/c/d/e)
//   - Journal XFS_ILOG_DEXT resurrecting truncated deleted files (/tree/proj/src/core/main.go 200KB)
//   - Symlink restoration (/tree/proj/docs/readme_link.md)
func TestRealImageFastJournalAndSymlinkRegression(t *testing.T) {
	imgPath := filepath.Join("..", "..", "xfs_test_block")
	if _, err := os.Stat(imgPath); err != nil {
		t.Skip("xfs_test_block not present in repo root; skipping real 20GB regression test")
	}

	tmpDir := t.TempDir()

	// 1. Verify -fast rejects -range and -resume
	if _, err := scanner.Run(scanner.Options{
		DevicePath: imgPath,
		OutputDir:  filepath.Join(tmpDir, "bad_fast"),
		FastMode:   true,
		RangeEnd:   1024 * 1024,
	}); err == nil {
		t.Fatalf("expected -fast with -range to fail")
	}
	if _, err := scanner.Run(scanner.Options{
		DevicePath: imgPath,
		OutputDir:  filepath.Join(tmpDir, "bad_fast_resume"),
		FastMode:   true,
		Resume:     true,
	}); err == nil {
		t.Fatalf("expected -fast with -resume to fail")
	}

	// 2. Run parallel -fast scan with Journal enabled
	packDir := filepath.Join(tmpDir, "fast_pack")
	m, err := scanner.Run(scanner.Options{
		DevicePath:  imgPath,
		OutputDir:   packDir,
		Workers:     4,
		FastMode:    true,
		ScanJournal: true,
		ParseUnused: true,
	})
	if err != nil {
		t.Fatalf("fast scan failed: %v", err)
	}
	if m.ScanMode != "fast" || len(m.Ranges) != 0 {
		t.Fatalf("expected ScanMode=fast and empty Ranges, got mode=%q ranges=%+v", m.ScanMode, m.Ranges)
	}

	// 3. Verify Journal resurrected deleted /tree/deep & b/c/d/e, while active reused dir /dirtydir (ino=133)
	// was NOT overwritten by the historical Journal edge (50331777 -> "a" ino=133 is preserved in AltEdges).
	skel, err := graph.Build(packDir)
	if err != nil {
		t.Fatal(err)
	}
	foundDeep := false
	foundDirty := false
	foundDeepE := false
	for _, n := range skel.Nodes {
		p, _ := skel.ResolvePath(n.Ino)
		if p == "/tree/deep" {
			foundDeep = true
		}
		if p == "/dirtydir" {
			foundDirty = true
		}
		if filepath.Base(p) == "e" {
			foundDeepE = true
		}
	}
	if !foundDeep || !foundDirty || !foundDeepE {
		t.Fatalf("expected /tree/deep(%v), active /dirtydir(%v), and resurrected leaf dir e(%v)", foundDeep, foundDirty, foundDeepE)
	}
	if len(skel.AltEdges) == 0 {
		t.Fatalf("expected historical reused-inode parent edge in AltEdges")
	}

	// 4. Restore with TSV export and verify Journal XFS_ILOG_DEXT salvage + TSV effective size + symlink restoration
	outDir := filepath.Join(tmpDir, "restored")
	tsvPath := filepath.Join(tmpDir, "files.tsv")
	stats, err := Run(Options{
		PackDir:       packDir,
		DevicePath:    imgPath,
		OutDir:        outDir,
		ExportListTSV: tsvPath,
		MaxTier:       1,
	})
	if err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if stats.JournalSalvaged < 5 || stats.RestoredSymlinks < 1 || stats.FailedFiles != 0 {
		t.Fatalf("unexpected real-image restore stats: %+v", stats)
	}

	tsvData, err := os.ReadFile(tsvPath)
	if err != nil {
		t.Fatal(err)
	}
	tsvText := string(tsvData)
	if !strings.Contains(tsvText, "\t200000\t") || !strings.Contains(tsvText, "\tjournal_salvaged\t") || !strings.Contains(tsvText, "# AG summary:") {
		t.Fatalf("expected dump TSV with AG summary, status=journal_salvaged, and effective size 200000")
	}

	// 5. Verify truncated dump text (including a mid-number cut final partial line) restores cleanly with -by-ag
	var pickedLines []string
	pickedJournal := false
	for _, line := range strings.Split(tsvText, "\n") {
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "ino\t") || strings.Contains(line, "/tree/proj/src/core/main.go") {
			pickedLines = append(pickedLines, line)
		} else if !pickedJournal && strings.Contains(line, "\tjournal_salvaged\t") {
			pickedLines = append(pickedLines, line)
			pickedJournal = true
		}
	}
	// Append a simulated mid-line truncation (partial inode number without tab) that must be safely ignored
	pickedLines = append(pickedLines, "16777")
	truncPath := filepath.Join(tmpDir, "truncated_pick.tsv")
	if err := os.WriteFile(truncPath, []byte(strings.Join(pickedLines, "\n")), 0644); err != nil {
		t.Fatal(err)
	}

	agOutDir := filepath.Join(tmpDir, "restored_by_ag")
	agStats, err := Run(Options{
		PackDir:       packDir,
		DevicePath:    imgPath,
		OutDir:        agOutDir,
		ImportListTSV: truncPath,
		GroupByAG:     true,
		MaxTier:       1,
	})
	if err != nil {
		t.Fatalf("truncated import -by-ag restore failed: %v", err)
	}
	if agStats.RestoredFiles != 2 || agStats.JournalSalvaged != 1 {
		t.Fatalf("expected 2 restored files (1 journal-salvaged) from truncated dump, got %+v", agStats)
	}
	if fi, err := os.Stat(filepath.Join(agOutDir, "ag_003/tree/proj/src/core/main.go")); err != nil || fi.Size() != 200000 {
		t.Fatalf("expected ag_003/tree/proj/src/core/main.go (200000B), got err=%v fi=%v", err, fi)
	}

	mainInfo, err := os.Stat(filepath.Join(outDir, "tree/proj/src/core/main.go"))
	if err != nil || mainInfo.Size() != 200000 {
		t.Fatalf("expected journal-salvaged main.go (200000B), got err=%v info=%v", err, mainInfo)
	}
	linkTarget, err := os.Readlink(filepath.Join(outDir, "tree/proj/docs/readme_link.md"))
	if err != nil || linkTarget == "" {
		t.Fatalf("expected restored symlink readme_link.md, got err=%v target=%q", err, linkTarget)
	}
	t.Logf("Real 20GB xfs_test_block regression PASSED: salvaged=%d symlinks=%d (%s -> %s)",
		stats.JournalSalvaged, stats.RestoredSymlinks, "readme_link.md", linkTarget)
}

func TestOversizedBucketAutoSpill(t *testing.T) {
	tmpDir := t.TempDir()
	packDir := filepath.Join(tmpDir, "pack")
	spillDir := filepath.Join(tmpDir, "spill")
	if err := os.MkdirAll(spillDir, 0755); err != nil {
		t.Fatal(err)
	}

	w, err := pack.CreateWriter(packDir, pack.Manifest{
		UUID:       "11111111-2222-3333-4444-555555555555",
		BlockSize:  4096,
		InodeSize:  512,
		AGBlocks:   1024,
		AGBlkLog:   10,
		RootIno:    128,
		NumBuckets: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteDirEdge(pack.DirEdgeRec{ParentIno: 128, DirIno: 200, Tier: pack.Tier1Certain, Name: "big"}); err != nil {
		t.Fatal(err)
	}
	const nFiles = 500
	for i := 0; i < nFiles; i++ {
		ino := uint64(1000 + i)
		if err := w.WriteInode(pack.InodeRec{Ino: ino, Size: 128, Mode: 0100644, Format: 2}); err != nil {
			t.Fatal(err)
		}
		if err := w.WriteFileEdge(pack.FileEdgeRec{FileIno: ino, DirIno: 200, FType: 1, Tier: pack.Tier1Certain, Name: "f.bin"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Force spill with tiny MemLimitBytes (4096B -> spillThreshold=1024B)
	tsvPath := filepath.Join(tmpDir, "spilled.tsv")
	stats, err := Run(Options{
		PackDir:       packDir,
		ExportListTSV: tsvPath,
		MaxTier:       1,
		MemLimitBytes: 4096,
		SpillDir:      spillDir,
		DryRun:        true,
	})
	if err != nil {
		t.Fatalf("spilled run failed: %v", err)
	}
	if stats.SpilledBuckets == 0 {
		t.Fatalf("expected SpilledBuckets > 0 under 4KB MemLimitBytes, got %+v", stats)
	}
	if stats.MatchedFiles != nFiles {
		t.Fatalf("expected %d matched files across spilled sub-buckets, got %d", nFiles, stats.MatchedFiles)
	}
	// Verify spill temp directories were cleanly removed
	entries, err := os.ReadDir(spillDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected spillDir to be empty after completion, left %d entries", len(entries))
	}
}

// TestResidualDataForkSalvageWithoutJournal verifies that even with Journal completely disabled
// (simulating a 2GB log rollover after massive rm -rf), deleted inodes on real xfs_test_block
// still have their contents salvaged from untouched bmbt_rec_t extents in data fork (offset 176+).
func TestResidualDataForkSalvageWithoutJournal(t *testing.T) {
	imgPath := filepath.Join("..", "..", "xfs_test_block")
	if _, err := os.Stat(imgPath); err != nil {
		t.Skip("xfs_test_block not present in repo root")
	}

	tmpDir := t.TempDir()
	packDir := filepath.Join(tmpDir, "no_journal_pack")
	if _, err := scanner.Run(scanner.Options{
		DevicePath:  imgPath,
		OutputDir:   packDir,
		Workers:     4,
		FastMode:    true,
		ScanJournal: false, // Simulate rolled-over journal
		ParseUnused: true,
	}); err != nil {
		t.Fatalf("fast scan without journal failed: %v", err)
	}

	outDir := filepath.Join(tmpDir, "restored")
	stats, err := Run(Options{
		PackDir:        packDir,
		DevicePath:     imgPath,
		OutDir:         outDir,
		MaxTier:        1,
		IncludeOrphans: true,
	})
	if err != nil {
		t.Fatalf("restore without journal failed: %v", err)
	}
	if stats.JournalSalvaged != 0 {
		t.Fatalf("expected JournalSalvaged=0 when journal disabled, got %d", stats.JournalSalvaged)
	}
	if stats.ResidualSalvaged == 0 {
		t.Fatalf("expected ResidualSalvaged > 0 from untouched data fork extents, got %+v", stats)
	}
	t.Logf("No-journal Residual Data Fork salvage PASSED: residual_salvaged=%d (total restored=%d, bytes=%d)",
		stats.ResidualSalvaged, stats.RestoredFiles, stats.BytesRestored)
}

// TestJournalOnlyWithTargetDirSalvage tests sub-second online recovery (-journal-only + -dir)
// on the real 20GB xfs_test_block image without walking AG inobts or scanning the 20GB disk.
func TestJournalOnlyWithTargetDirSalvage(t *testing.T) {
	imgPath := filepath.Join("..", "..", "xfs_test_block")
	if _, err := os.Stat(imgPath); err != nil {
		t.Skip("xfs_test_block not present in repo root")
	}

	tmpDir := t.TempDir()
	packDir := filepath.Join(tmpDir, "quick_pack")
	m, err := scanner.Run(scanner.Options{
		DevicePath:  imgPath,
		OutputDir:   packDir,
		JournalOnly: true,
		TargetDir:   "/tree/bigdir",
		ParseUnused: true,
	})
	if err != nil {
		t.Fatalf("-journal-only -dir scan failed: %v", err)
	}
	if m.ScanMode != "journal-only" {
		t.Fatalf("expected ScanMode=journal-only, got %q", m.ScanMode)
	}

	outDir := filepath.Join(tmpDir, "quick_out")
	stats, err := Run(Options{
		PackDir:    packDir,
		DevicePath: imgPath,
		OutDir:     outDir,
		MaxTier:    1,
	})
	if err != nil {
		t.Fatalf("-journal-only restore failed: %v", err)
	}
	if stats.RestoredFiles == 0 || stats.JournalSalvaged == 0 {
		t.Fatalf("expected restored and journal-salvaged files in -journal-only mode, got %+v", stats)
	}
	t.Logf("-journal-only -dir /tree/bigdir PASSED: restored=%d (journal_salvaged=%d, residual_fork=%d, bytes=%d)",
		stats.RestoredFiles, stats.JournalSalvaged, stats.ResidualSalvaged, stats.BytesRestored)
}
