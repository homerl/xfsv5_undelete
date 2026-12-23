// Copyright (c) 2026 homerl
// SPDX-License-Identifier: LicenseRef-MITNC-1.0
//
// MIT + NO CLAUDE License (MITNC-1.0) - see LICENSE.

package progress

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Reporter tracks lock-free progress, read/write throughput, and ETA, rendering a single-line terminal bar.
type Reporter struct {
	label      string
	out        io.Writer
	isTTY      bool
	totalBytes atomic.Uint64
	doneBytes  atomic.Uint64
	readBytes  atomic.Uint64
	writeBytes atomic.Uint64
	items      atomic.Uint64
	itemLabel  string

	startTime time.Time
	stopCh    chan struct{}
	doneCh    chan struct{}
	stopOnce  sync.Once

	// Sliding window state (accessed only by render goroutine)
	lastTick   time.Time
	lastRead   uint64
	lastWrite  uint64
	lastDone   uint64
	emaReadSpd float64
	emaWrSpd   float64
	emaDoneSpd float64
}

// Start creates and starts a background progress reporter writing to os.Stderr.
// Pass totalBytes == 0 if total size is unknown (will render throughput without percentage/ETA).
func Start(label string, totalBytes uint64, itemLabel string) *Reporter {
	now := time.Now()
	tty := false
	if fi, err := os.Stderr.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
		tty = true
	}
	r := &Reporter{
		label:     label,
		out:       os.Stderr,
		isTTY:     tty,
		itemLabel: itemLabel,
		startTime: now,
		lastTick:  now,
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	r.totalBytes.Store(totalBytes)
	go r.loop()
	return r
}

func (r *Reporter) SetTotal(total uint64) {
	if r == nil {
		return
	}
	r.totalBytes.Store(total)
}

func (r *Reporter) AddDone(n uint64) {
	if r == nil || n == 0 {
		return
	}
	r.doneBytes.Add(n)
}

func (r *Reporter) AddRead(n uint64) {
	if r == nil || n == 0 {
		return
	}
	r.readBytes.Add(n)
}

func (r *Reporter) AddWrite(n uint64) {
	if r == nil || n == 0 {
		return
	}
	r.writeBytes.Add(n)
}

func (r *Reporter) AddItems(n uint64) {
	if r == nil || n == 0 {
		return
	}
	r.items.Add(n)
}

// Finish stops the background ticker, prints the final 100%/summary line, and outputs a newline.
func (r *Reporter) Finish() {
	if r == nil {
		return
	}
	r.stopOnce.Do(func() {
		close(r.stopCh)
		<-r.doneCh
		r.render(true)
		if r.isTTY {
			fmt.Fprintln(r.out)
		}
	})
}

func (r *Reporter) loop() {
	defer close(r.doneCh)
	interval := 250 * time.Millisecond
	if !r.isTTY {
		// When redirected to a log file (e.g. nohup > scan.log), log clean newline status every 5s
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
			r.render(false)
		}
	}
}

func (r *Reporter) render(final bool) {
	now := time.Now()
	dt := now.Sub(r.lastTick).Seconds()
	elapsed := now.Sub(r.startTime).Seconds()

	total := r.totalBytes.Load()
	done := r.doneBytes.Load()
	if final && total > 0 && done < total {
		done = total
	}
	rd := r.readBytes.Load()
	wr := r.writeBytes.Load()
	items := r.items.Load()

	var readSpd, wrSpd, doneSpd float64
	if final {
		if elapsed > 0.001 {
			readSpd = float64(rd) / elapsed
			wrSpd = float64(wr) / elapsed
			doneSpd = float64(done) / elapsed
		}
	} else if dt >= 0.05 {
		instR := float64(rd-r.lastRead) / dt
		instW := float64(wr-r.lastWrite) / dt
		instD := float64(done-r.lastDone) / dt

		const alpha = 0.35
		if r.emaReadSpd == 0 && instR > 0 {
			r.emaReadSpd = instR
		} else {
			r.emaReadSpd = alpha*instR + (1-alpha)*r.emaReadSpd
		}
		if r.emaWrSpd == 0 && instW > 0 {
			r.emaWrSpd = instW
		} else {
			r.emaWrSpd = alpha*instW + (1-alpha)*r.emaWrSpd
		}
		if r.emaDoneSpd == 0 && instD > 0 {
			r.emaDoneSpd = instD
		} else {
			r.emaDoneSpd = alpha*instD + (1-alpha)*r.emaDoneSpd
		}

		readSpd = r.emaReadSpd
		wrSpd = r.emaWrSpd
		doneSpd = r.emaDoneSpd

		r.lastTick = now
		r.lastRead = rd
		r.lastWrite = wr
		r.lastDone = done
	} else {
		readSpd = r.emaReadSpd
		wrSpd = r.emaWrSpd
		doneSpd = r.emaDoneSpd
	}

	var barStr, pctStr, sizeStr, etaStr string
	if total > 0 {
		pct := float64(done) / float64(total)
		if pct > 1 {
			pct = 1
		}
		barStr = renderBar(pct, 24)
		pctStr = fmt.Sprintf("%5.1f%%", pct*100)
		sizeStr = fmt.Sprintf("%s/%s", formatBytes(done), formatBytes(total))
		if final {
			etaStr = fmt.Sprintf("Done in %s", formatDuration(time.Since(r.startTime)))
		} else if done >= total {
			etaStr = "ETA 00:00:00"
		} else if doneSpd > 1 {
			remSec := float64(total-done) / doneSpd
			etaStr = "ETA " + formatDuration(time.Duration(remSec*float64(time.Second)))
		} else if elapsed > 0.5 && done > 0 {
			avgSpd := float64(done) / elapsed
			remSec := float64(total-done) / avgSpd
			etaStr = "ETA " + formatDuration(time.Duration(remSec*float64(time.Second)))
		} else {
			etaStr = "ETA --:--:--"
		}
	} else {
		barStr = "[........................]"
		pctStr = "  --%"
		sizeStr = formatBytes(done)
		etaStr = fmt.Sprintf("Elapsed %s", formatDuration(time.Since(r.startTime)))
	}

	itemPart := ""
	if r.itemLabel != "" {
		itemPart = fmt.Sprintf(" | %d %s", items, r.itemLabel)
	}

	if r.isTTY {
		line := fmt.Sprintf("\r[%-7s] %s %s | %s%s | R: %s/s | W: %s/s | %s\033[K",
			r.label, barStr, pctStr, sizeStr, itemPart,
			formatBytes(uint64(readSpd)), formatBytes(uint64(wrSpd)), etaStr)
		fmt.Fprint(r.out, line)
	} else {
		line := fmt.Sprintf("[%-7s] %s | %s%s | R: %s/s | W: %s/s | %s\n",
			r.label, strings.TrimSpace(pctStr), sizeStr, itemPart,
			formatBytes(uint64(readSpd)), formatBytes(uint64(wrSpd)), etaStr)
		fmt.Fprint(r.out, line)
	}
}

func renderBar(pct float64, width int) string {
	filled := int(pct * float64(width))
	if filled > width {
		filled = width
	}
	if filled <= 0 {
		return "[" + strings.Repeat(".", width) + "]"
	}
	if filled == width {
		return "[" + strings.Repeat("=", width) + "]"
	}
	return "[" + strings.Repeat("=", filled-1) + ">" + strings.Repeat(".", width-filled) + "]"
}

func formatBytes(b uint64) string {
	const (
		KiB = 1024
		MiB = 1024 * KiB
		GiB = 1024 * MiB
		TiB = 1024 * GiB
	)
	switch {
	case b >= TiB:
		return fmt.Sprintf("%.2f TiB", float64(b)/TiB)
	case b >= GiB:
		return fmt.Sprintf("%.2f GiB", float64(b)/GiB)
	case b >= MiB:
		return fmt.Sprintf("%.1f MiB", float64(b)/MiB)
	case b >= KiB:
		return fmt.Sprintf("%.1f KiB", float64(b)/KiB)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	totalSec := int64(d.Seconds())
	h := totalSec / 3600
	m := (totalSec % 3600) / 60
	s := totalSec % 60
	if h > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}
