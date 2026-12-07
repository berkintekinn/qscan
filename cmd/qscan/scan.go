package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/berkintekinn/qscan/internal/report"
	"github.com/berkintekinn/qscan/internal/scan"
	"github.com/berkintekinn/qscan/internal/score"
	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

// errBelowThreshold signals a successful scan whose score failed --fail-under.
type errBelowThreshold struct{ got, want float64 }

func (e errBelowThreshold) Error() string {
	return fmt.Sprintf("mean score %.1f is below --fail-under %.1f", e.got, e.want)
}

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	input := fs.String("i", "", "target list: .txt (one per line) or .csv (domain column or rank,domain); - for stdin")
	outDir := fs.String("o", "qscan-report", "output directory")
	formats := fs.String("format", "html,json,csv", "comma-separated output formats: html, json, csv")
	concurrency := fs.Int("concurrency", 5, "targets scanned in parallel")
	rate := fs.Float64("rate", 2, "new targets started per second (global)")
	timeout := fs.Duration("timeout", 8*time.Second, "per-handshake timeout")
	weights := fs.String("weights", "", "YAML scoring model (see internal/score/default.yaml)")
	baseline := fs.String("baseline", "", "previous report.json to compare against")
	failUnder := fs.Float64("fail-under", -1, "exit with code 3 if the mean score is below this value")
	quiet := fs.Bool("q", false, "no progress output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	targets := fs.Args()
	if *input != "" {
		list, err := readList(*input)
		if err != nil {
			return err
		}
		targets = append(targets, list...)
	}
	if len(targets) == 0 {
		return fmt.Errorf("scan: no targets (use -i file or pass targets)")
	}
	if *concurrency < 1 || *rate <= 0 {
		return fmt.Errorf("scan: --concurrency must be >= 1 and --rate > 0")
	}
	want := strings.Split(*formats, ",")
	for _, f := range want {
		if !slices.Contains([]string{"html", "json", "csv"}, f) {
			return fmt.Errorf("scan: unknown format %q", f)
		}
	}
	model := score.Default()
	if *weights != "" {
		m, err := score.Load(*weights)
		if err != nil {
			return err
		}
		model = m
	}
	var base *report.Report
	if *baseline != "" {
		b, err := report.Load(*baseline)
		if err != nil {
			return err
		}
		base = b
	}

	opts := scan.Options{Concurrency: *concurrency, Rate: *rate, Probe: tlsprobe.Options{Timeout: *timeout}}
	if !*quiet {
		opts.Progress = func(done, total int, r *tlsprobe.Result) {
			fmt.Fprintf(stderr, "[%d/%d] %s %s\n", done, total, r.Target, progressNote(r))
		}
	}
	results := scan.Run(ctx, targets, opts, tlsprobe.Probe)
	rep := report.Build(results, model, version())
	if base != nil {
		rep.Diff = report.Compare(base, rep)
	}

	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		return err
	}
	for _, f := range want {
		p := filepath.Join(*outDir, "report."+f)
		if err := writeFile(p, func(w io.Writer) error {
			switch f {
			case "html":
				return rep.WriteHTML(w)
			case "json":
				return rep.WriteJSON(w)
			}
			return rep.WriteCSV(w)
		}); err != nil {
			return err
		}
		fmt.Fprintln(stderr, "wrote", p)
	}
	if err := rep.WriteText(stdout); err != nil {
		return err
	}
	if *failUnder >= 0 {
		if rep.Summary.MeanScore == nil {
			return fmt.Errorf("--fail-under: no target could be scored")
		}
		if *rep.Summary.MeanScore < *failUnder {
			return errBelowThreshold{*rep.Summary.MeanScore, *failUnder}
		}
	}
	return ctx.Err()
}

func progressNote(r *tlsprobe.Result) string {
	switch {
	case !r.Reachable:
		return "unreachable: " + r.Error
	case r.PQPreferred == tlsprobe.Yes:
		return "PQ (" + r.Group + ")"
	case r.PQSupported == tlsprobe.Yes:
		return "PQ supported, not preferred"
	case r.PQSupported == tlsprobe.No:
		return "classical only"
	}
	return "PQ unknown"
}

func readList(path string) ([]string, error) {
	if path == "-" {
		return scan.ReadTargets(os.Stdin)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return scan.ReadTargets(f)
}

// writeFile writes atomically enough for reports: to a temp file, then rename.
func writeFile(path string, fn func(io.Writer) error) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func cmdDiff(args []string, out io.Writer) error {
	if len(args) != 2 {
		return fmt.Errorf("usage: qscan diff <old.json> <new.json>")
	}
	old, err := report.Load(args[0])
	if err != nil {
		return err
	}
	cur, err := report.Load(args[1])
	if err != nil {
		return err
	}
	return report.Compare(old, cur).WriteText(out)
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
