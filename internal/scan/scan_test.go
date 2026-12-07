package scan

import (
	"context"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

func TestReadTargets(t *testing.T) {
	tests := []struct {
		name, in string
		want     []string
	}{
		{"plain text", "# list\nexample.com\n\nexample.org:8443\nEXAMPLE.com\n", []string{"example.com", "example.org:8443"}},
		{"tranco", "1,google.com\n2,example.com\n", []string{"google.com", "example.com"}},
		{"header", "rank,domain,notes\n1,a.com,x\n2,b.com,y\n", []string{"a.com", "b.com"}},
		{"header host first", "host\nc.com\n", []string{"c.com"}},
	}
	for _, tc := range tests {
		got, err := ReadTargets(strings.NewReader(tc.in))
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
	if _, err := ReadTargets(strings.NewReader("# only comments\n")); err == nil {
		t.Error("empty input must be an error")
	}
}

func TestRunOrderAndConcurrency(t *testing.T) {
	targets := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	var inflight, peak atomic.Int32
	probe := func(_ context.Context, target string, _ tlsprobe.Options) *tlsprobe.Result {
		n := inflight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		inflight.Add(-1)
		return &tlsprobe.Result{Target: target}
	}
	calls := 0
	res := Run(context.Background(), targets, Options{Concurrency: 3, Rate: 1000, Progress: func(int, int, *tlsprobe.Result) { calls++ }}, probe)
	for i, r := range res {
		if r.Target != targets[i] {
			t.Fatalf("result %d is %q, want %q (order must be preserved)", i, r.Target, targets[i])
		}
	}
	if peak.Load() > 3 {
		t.Errorf("peak concurrency %d exceeds limit 3", peak.Load())
	}
	if calls != len(targets) {
		t.Errorf("progress called %d times, want %d", calls, len(targets))
	}
}

func TestRunRateLimit(t *testing.T) {
	probe := func(_ context.Context, target string, _ tlsprobe.Options) *tlsprobe.Result {
		return &tlsprobe.Result{Target: target}
	}
	start := time.Now()
	Run(context.Background(), []string{"a", "b", "c", "d", "e"}, Options{Concurrency: 5, Rate: 20}, probe)
	// 5 targets at 20/s: the first starts immediately, then 4 intervals of 50ms.
	if el := time.Since(start); el < 190*time.Millisecond {
		t.Errorf("5 targets at 20/s finished in %v; rate limit not applied", el)
	}
}

func TestRunCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	probe := func(_ context.Context, target string, _ tlsprobe.Options) *tlsprobe.Result {
		cancel()
		return &tlsprobe.Result{Target: target, Reachable: true}
	}
	res := Run(ctx, []string{"a", "b", "c"}, Options{Concurrency: 1, Rate: 1}, probe)
	if len(res) != 3 || !res[0].Reachable {
		t.Fatalf("first target should be scanned: %+v", res[0])
	}
	for _, r := range res[1:] {
		if r.Reachable || !strings.HasPrefix(r.Error, "not scanned") || r.PQSupported != tlsprobe.Unknown {
			t.Errorf("unscanned target %q must be reported as unknown, got %+v", r.Target, r)
		}
	}
}
