// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package main

import "testing"

func TestValidateTierAndParseByteSize(t *testing.T) {
	for _, bad := range []int{-1, 0, 4, 255} {
		if err := validateTier(bad); err == nil {
			t.Fatalf("expected error for tier %d", bad)
		}
	}
	for _, good := range []int{1, 2, 3} {
		if err := validateTier(good); err != nil {
			t.Fatalf("unexpected error for tier %d: %v", good, err)
		}
	}

	cases := map[string]uint64{
		"0":     0,
		"512":   512,
		"512B":  512,
		"4K":    4 << 10,
		"4KB":   4 << 10,
		"4KiB":  4 << 10,
		"64MB":  64 << 20,
		"2GB":   2 << 30,
		"2GiB":  2 << 30,
		"40T":   40 << 40,
		"40TiB": 40 << 40,
	}
	for in, want := range cases {
		got, err := parseByteSize(in)
		if err != nil || got != want {
			t.Fatalf("parseByteSize(%q) = (%d, %v), want (%d, nil)", in, got, err, want)
		}
	}

	if _, err := parseByteSize("999999999999999999T"); err == nil {
		t.Fatalf("expected uint64 overflow error")
	}
}
