// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package restore

import (
	"bytes"
	"os"

	"xfsv5_undelete/internal/pack"
	"xfsv5_undelete/internal/xfsv5"
)

// chunkAffinity tracks the dominant directory, UID, and MTime of known files inside a 64-inode XFS chunk.
type chunkAffinity struct {
	DirIno   uint64
	UID      uint32
	MTimeSec int64
	Votes    uint32
}

// buildChunkAffinityMap scans matched edges across buckets to map 64-inode chunks (ino >> 6)
// to their dominant directory, UID, and MTime for Tier 3 orphan clustering.
func buildChunkAffinityMap(packDir string, m pack.Manifest, maxTier uint8) (map[uint64]chunkAffinity, error) {
	affinity := make(map[uint64]chunkAffinity)

	for b := 0; b < m.NumBuckets; b++ {
		// Load active inodes in this bucket for UID/MTime lookup
		inoMeta := make(map[uint64]pack.InodeRec)
		if err := pack.StreamInodesBucket(packDir, b, func(rec pack.InodeRec) error {
			if rec.Mode != 0 {
				inoMeta[rec.Ino] = rec
			}
			return nil
		}); err != nil {
			return nil, err
		}
		if len(inoMeta) == 0 {
			continue
		}

		// Vote per chunk from matched non-directory file edges
		if err := pack.StreamFileEdgesBucket(packDir, b, func(fileIno, dirIno uint64, ftype, flags, tier uint8, name []byte) error {
			if tier > maxTier || ftype == xfsv5.FTypeDir || dirIno == 0 {
				return nil
			}
			rec, ok := inoMeta[fileIno]
			if !ok {
				return nil
			}
			// Boyer-Moore majority vote per 64-inode chunk (zero extra memory)
			chunkID := fileIno >> 6
			cur := affinity[chunkID]
			switch {
			case cur.Votes == 0:
				cur.DirIno = dirIno
				cur.UID = rec.UID
				cur.MTimeSec = rec.MTimeSec
				cur.Votes = 1
			case cur.DirIno == dirIno:
				cur.Votes++
			default:
				cur.Votes--
			}
			affinity[chunkID] = cur
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return affinity, nil
}

// matchOrphanToChunk attempts to cluster an orphan file into a nearby directory
// using its 64-inode chunk (or adjacent ±1 chunk) + UID + MTime correlation.
func matchOrphanToChunk(rec pack.InodeRec, affinity map[uint64]chunkAffinity) (uint64, bool) {
	if len(affinity) == 0 {
		return 0, false
	}
	chunkID := rec.Ino >> 6
	candidates := [3]uint64{chunkID, chunkID - 1, chunkID + 1}

	for _, cid := range candidates {
		aff, ok := affinity[cid]
		if !ok || aff.DirIno == 0 {
			continue
		}
		// Require UID match
		if rec.UID != aff.UID {
			continue
		}
		// Require MTime within 24 hours if both timestamps are present
		if rec.MTimeSec > 0 && aff.MTimeSec > 0 {
			if absDiffInt64(rec.MTimeSec, aff.MTimeSec) > 86400 {
				continue
			}
		}
		return aff.DirIno, true
	}
	return 0, false
}

// guessExtFromMagic reads the first 512 bytes of an orphan file to attach a helpful extension (e.g. ".pdf", ".jpg").
func guessExtFromMagic(
	devFile *os.File,
	m pack.Manifest,
	rec pack.InodeRec,
	journalExts map[uint64]pack.JournalExtRec,
	fsbToOff xfsv5.FSBConverter,
	inodeBuf []byte,
) string {
	if devFile == nil {
		return ""
	}
	hdr, ok := readFirst512Bytes(devFile, m, rec, journalExts, fsbToOff, inodeBuf)
	if !ok || len(hdr) < 4 {
		return ""
	}
	switch {
	case bytes.HasPrefix(hdr, []byte("%PDF-")):
		return ".pdf"
	case bytes.HasPrefix(hdr, []byte{0xff, 0xd8, 0xff}):
		return ".jpg"
	case bytes.HasPrefix(hdr, []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
		return ".png"
	case bytes.HasPrefix(hdr, []byte("GIF87a")), bytes.HasPrefix(hdr, []byte("GIF89a")):
		return ".gif"
	case bytes.HasPrefix(hdr, []byte{0x1f, 0x8b}):
		return ".gz"
	case bytes.HasPrefix(hdr, []byte{'P', 'K', 0x03, 0x04}):
		return ".zip"
	case bytes.HasPrefix(hdr, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return ".xz"
	case bytes.HasPrefix(hdr, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		return ".zst"
	case bytes.HasPrefix(hdr, []byte("SQLite format 3\x00")):
		return ".sqlite"
	case len(hdr) >= 8 && bytes.Equal(hdr[4:8], []byte("ftyp")):
		return ".mp4"
	case isMostlyText(hdr):
		return ".txt"
	default:
		return ""
	}
}
