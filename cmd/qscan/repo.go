package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/berkintekinn/qscan/internal/inventory"
	"github.com/berkintekinn/qscan/internal/pqc"
)

// errClassicalFound signals --fail-on-classical; mapped to exit code 3 like --fail-under.
type errClassicalFound struct{ n int }

func (e errClassicalFound) Error() string {
	return fmt.Sprintf("%d quantum-vulnerable assets found outside tests and dependencies (--fail-on-classical)", e.n)
}

func cmdRepo(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("repo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text, json or cbom (CycloneDX 1.6)")
	out := fs.String("o", "", "write output to this file instead of stdout")
	failOn := fs.Bool("fail-on-classical", false, "exit with code 3 if quantum-vulnerable assets are found (tests and dependencies excluded)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: qscan repo [flags] <path>")
	}
	if *format != "text" && *format != "json" && *format != "cbom" {
		return fmt.Errorf("repo: unknown format %q", *format)
	}
	res, err := inventory.Scan(fs.Arg(0))
	if err != nil {
		return err
	}
	render := func(w io.Writer) error {
		switch *format {
		case "json":
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		case "cbom":
			return res.WriteCBOM(w, version())
		}
		return writeInventoryText(w, res)
	}
	if *out != "" {
		if err := writeFile(*out, render); err != nil {
			return err
		}
		fmt.Fprintln(stderr, "wrote", *out)
	} else if err := render(stdout); err != nil {
		return err
	}
	if *failOn {
		n := 0
		for _, o := range res.Occurrences {
			if o.Class == pqc.Classical && !o.Test && o.Kind != inventory.KindDependency {
				n++
			}
		}
		if n > 0 {
			return errClassicalFound{n}
		}
	}
	return nil
}

func writeInventoryText(w io.Writer, res *inventory.Result) error {
	c := res.Counts()
	fmt.Fprintf(w, "Scanned %d files in %s: %d quantum-vulnerable, %d post-quantum, %d unknown\n\n",
		res.FilesScanned, res.Root, c[pqc.Classical], c[pqc.PostQuantum], c[pqc.Unknown])
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "LOCATION\tKIND\tALGORITHM\tDETAIL\tCLASS\tCONFIDENCE\tEVIDENCE")
	for _, o := range res.Occurrences {
		loc := fmt.Sprintf("%s:%d", o.File, o.Line)
		if o.Test {
			loc += " (test)"
		}
		ev := o.Snippet
		if o.Subject != "" {
			ev = o.Subject + ", signed " + o.SigAlg
		}
		detail := o.Detail
		if o.Version != "" {
			detail += "@" + o.Version
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", loc, o.Kind, o.Algorithm, orDash(detail), o.Class, o.Confidence, ev)
	}
	return tw.Flush()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
