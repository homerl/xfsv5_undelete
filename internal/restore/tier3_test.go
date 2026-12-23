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

	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/xfsv5"
)

func TestTier3OrphanClusteringAndImportTSV(t *testing.T) {
	tmpDir := t.TempDir()
	packDir := filepath.Join(tmpDir, "pack")

	m := pack.Manifest{
		UUID:       "11111111-2222-3333-4444-555555555555",
		BlockSize:  4096,
		InodeSize:  512,
		RootIno:    128,
		NumBuckets: 4,
	}
	w, err := pack.CreateWriter(packDir, m)
	if err != nil {
		t.Fatal(err)
	}
	// Directory /photos (ino=200, parent=128)
	if err := w.WriteDirEdge(pack.DirEdgeRec{ParentIno: 128, DirIno: 200, Tier: pack.Tier1Certain, Name: "photos"}); err != nil {
		t.Fatal(err)
	}
	// Known file ino=1025 (chunk 16) inside /photos with UID=1000, MTime=1700000100
	if err := w.WriteInode(pack.InodeRec{Ino: 1025, Size: 100, UID: 1000, MTimeSec: 1700000100, Mode: xfsv5.ModeReg | 0644, Format: xfsv5.DinodeFmtExtents}); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFileEdge(pack.FileEdgeRec{FileIno: 1025, DirIno: 200, FType: xfsv5.FTypeRegFile, Tier: pack.Tier1Certain, Name: "img_001.jpg"}); err != nil {
		t.Fatal(err)
	}
	// Orphan file ino=1030 (same 64-inode chunk 16, same UID=1000, MTime within 60s) -> should cluster under /photos/__suspected_orphans__/
	if err := w.WriteInode(pack.InodeRec{Ino: 1030, Size: 200, UID: 1000, MTimeSec: 1700000160, Mode: xfsv5.ModeReg | 0644, Format: xfsv5.DinodeFmtExtents}); err != nil {
		t.Fatal(err)
	}
	// Unrelated orphan file ino=99999 (different chunk & UID=0) -> stays in orphans/
	if err := w.WriteInode(pack.InodeRec{Ino: 99999, Size: 300, UID: 0, MTimeSec: 1600000000, Mode: xfsv5.ModeReg | 0644, Format: xfsv5.DinodeFmtExtents}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run with Tier 3 + IncludeOrphans -> export TSV
	tsvPath := filepath.Join(tmpDir, "all.tsv")
	stats, err := Run(Options{
		PackDir:        packDir,
		ExportListTSV:  tsvPath,
		MaxTier:        pack.Tier3Cluster,
		IncludeOrphans: true,
		DryRun:         true,
	})
	if err != nil {
		t.Fatalf("Tier 3 dry-run failed: %v", err)
	}
	if stats.ClusteredOrphans != 1 || stats.OrphanFiles != 2 {
		t.Fatalf("expected ClusteredOrphans=1 OrphanFiles=2, got %+v", stats)
	}

	tsvBytes, err := os.ReadFile(tsvPath)
	if err != nil {
		t.Fatal(err)
	}
	tsvText := string(tsvBytes)
	if !strings.Contains(tsvText, "/photos/__suspected_orphans__/ino_1030") {
		t.Fatalf("expected clustered orphan path in TSV, got:\n%s", tsvText)
	}
	if !strings.Contains(tsvText, "orphans/ino_99999") {
		t.Fatalf("expected unclustered orphan path in TSV, got:\n%s", tsvText)
	}

	// 2. Test -import-tsv targeted filtering (select ONLY ino 1030)
	selectedTSV := filepath.Join(tmpDir, "selected.tsv")
	if err := os.WriteFile(selectedTSV, []byte("ino\tsize\ttier\tis_deleted\tpath\n1030\t200\t3\tfalse\t/photos/__suspected_orphans__/ino_1030\n"), 0644); err != nil {
		t.Fatal(err)
	}
	selOutTSV := filepath.Join(tmpDir, "sel_out.tsv")
	selStats, err := Run(Options{
		PackDir:        packDir,
		ImportListTSV:  selectedTSV,
		ExportListTSV:  selOutTSV,
		MaxTier:        pack.Tier3Cluster,
		IncludeOrphans: true,
		DryRun:         true,
	})
	if err != nil {
		t.Fatalf("import-tsv dry-run failed: %v", err)
	}
	if selStats.MatchedFiles != 0 || selStats.OrphanFiles != 1 || selStats.ClusteredOrphans != 1 {
		t.Fatalf("expected only imported orphan ino 1030, got %+v", selStats)
	}
}
