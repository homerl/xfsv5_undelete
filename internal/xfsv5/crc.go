// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package xfsv5

import (
	"encoding/binary"
	"hash/crc32"
	"math/bits"
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

// VerifyCRC32C verifies an XFS v5 Castagnoli CRC32C checksum over buf,
// treating the 4-byte checksum field at crcOffset as zeros.
func VerifyCRC32C(buf []byte, crcOffset int) bool {
	if crcOffset < 0 || crcOffset+4 > len(buf) {
		return false
	}
	stored := binary.BigEndian.Uint32(buf[crcOffset : crcOffset+4])
	computed := ComputeCRC32C(buf, crcOffset)
	return stored == computed
}

// ComputeCRC32C computes the XFS v5 CRC32C checksum over buf with the
// 4-byte field at crcOffset zeroed out, returning the big-endian on-disk value
// matching xfs_db (XFS xfs_end_cksum applies cpu_to_le32 before storing as __be32,
// which byte-swaps the standard Castagnoli uint32 value).
func ComputeCRC32C(buf []byte, crcOffset int) uint32 {
	var zero [4]byte
	c := crc32.Update(0, castagnoliTable, buf[:crcOffset])
	c = crc32.Update(c, castagnoliTable, zero[:])
	c = crc32.Update(c, castagnoliTable, buf[crcOffset+4:])
	return bits.ReverseBytes32(c)
}
