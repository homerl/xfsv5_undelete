// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package progress

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestNonTTYCleanOutput(t *testing.T) {
	var buf bytes.Buffer
	now := time.Now()
	r := &Reporter{
		label:     "scan",
		out:       &buf,
		isTTY:     false,
		itemLabel: "inodes",
		startTime: now,
		lastTick:  now,
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	r.SetTotal(1024)
	r.AddRead(512)
	r.AddDone(512)
	r.AddItems(10)
	r.render(false)
	r.render(true)

	out := buf.String()
	if strings.Contains(out, "\r") || strings.Contains(out, "\033[K") {
		t.Fatalf("non-TTY output must not contain ANSI/CR control chars: %q", out)
	}
	if !strings.Contains(out, "10 inodes") || !strings.Contains(out, "100.0%") {
		t.Fatalf("unexpected non-TTY progress output: %q", out)
	}
}
