// Package scan runs the TLS probe over many targets with bounded
// concurrency and a global rate limit.
package scan

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

// Options controls a batch scan. Defaults are deliberately conservative.
type Options struct {
	Concurrency int     // parallel targets; default 5
	Rate        float64 // new targets started per second, across all workers; default 2
	Probe       tlsprobe.Options
	Progress    func(done, total int, r *tlsprobe.Result) // optional, called from one goroutine at a time
}

// ProbeFunc is the per-target probe; replaced in tests.
type ProbeFunc func(ctx context.Context, target string, opts tlsprobe.Options) *tlsprobe.Result

// Run probes all targets and returns results in input order. Targets not
// started because ctx was cancelled are reported as errors, not dropped.
func Run(ctx context.Context, targets []string, opts Options, probe ProbeFunc) []*tlsprobe.Result {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 5
	}
	if opts.Rate <= 0 {
		opts.Rate = 2
	}
	results := make([]*tlsprobe.Result, len(targets))
	ticker := time.NewTicker(time.Duration(float64(time.Second) / opts.Rate))
	defer ticker.Stop()

	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for range opts.Concurrency {
		wg.Go(func() {
			for i := range jobs {
				r := probe(ctx, targets[i], opts.Probe)
				mu.Lock()
				results[i] = r
				done++
				if opts.Progress != nil {
					opts.Progress(done, len(targets), r)
				}
				mu.Unlock()
			}
		})
	}
feed:
	for i := range targets {
		if i > 0 {
			select {
			case <-ticker.C:
			case <-ctx.Done():
				break feed
			}
		}
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	for i, r := range results {
		if r == nil {
			results[i] = &tlsprobe.Result{Target: targets[i], Error: "not scanned: " + context.Cause(ctx).Error(),
				PQSupported: tlsprobe.Unknown, PQPreferred: tlsprobe.Unknown, ClassicalAccepted: tlsprobe.Unknown, ChainVerified: tlsprobe.Unknown}
		}
	}
	return results
}

// ReadTargets parses a target list. Accepted formats:
//   - plain text: one target per line; blank lines and # comments ignored
//   - CSV with a header containing domain, host, hostname or target
//   - headerless "rank,domain" CSV (Tranco/Alexa style)
//
// Duplicates are removed, keeping the first occurrence.
func ReadTargets(r io.Reader) ([]string, error) {
	cr := csv.NewReader(r)
	cr.Comment = '#'
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	rows, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("reading targets: %w", err)
	}
	col := 0
	if len(rows) > 0 {
		if i := slices.IndexFunc(rows[0], func(h string) bool {
			return slices.Contains([]string{"domain", "host", "hostname", "target"}, strings.ToLower(strings.TrimSpace(h)))
		}); i >= 0 {
			col, rows = i, rows[1:]
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, row := range rows {
		c := col
		if len(row) == 2 && c == 0 {
			if _, err := strconv.Atoi(strings.TrimSpace(row[0])); err == nil {
				c = 1 // rank,domain
			}
		}
		if c >= len(row) {
			continue
		}
		t := strings.TrimSpace(row[c])
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, errors.New("no targets found in input")
	}
	return out, nil
}
