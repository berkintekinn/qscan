// Command qscan measures post-quantum readiness of TLS endpoints and code repositories.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

const usage = `qscan - quantum-readiness scanner

Usage:
  qscan tls  [flags] <host[:port]>...          probe endpoints and print every handshake
  qscan scan [flags] [-i list.txt] [targets...] batch scan, score, write HTML/JSON/CSV reports
  qscan diff <old.json> <new.json>             compare two scan reports
  qscan repo [flags] <path>                    crypto inventory of a code repository (text/JSON/CBOM)
  qscan version

Run "qscan <command> -h" for flags.

Exit codes: 0 ok, 1 error, 3 policy failure (--fail-under, --fail-on-classical).

Only scan systems you own or are authorized to test. qscan performs ordinary
TLS handshakes, but repeated probing can still be noticed or rate limited.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "tls":
		err = cmdTLS(ctx, args[1:], stdout)
	case "scan":
		err = cmdScan(ctx, args[1:], stdout, stderr)
	case "diff":
		err = cmdDiff(args[1:], stdout)
	case "repo":
		err = cmdRepo(args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, "qscan", version())
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	var below errBelowThreshold
	var classical errClassicalFound
	switch {
	case errors.As(err, &below), errors.As(err, &classical):
		fmt.Fprintln(stderr, "qscan:", err)
		return 3
	case errors.Is(err, flag.ErrHelp):
		return 0
	case err != nil:
		fmt.Fprintln(stderr, "qscan:", err)
		return 1
	}
	return 0
}

func cmdTLS(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON instead of text")
	timeout := fs.Duration("timeout", 8*time.Second, "per-handshake timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("tls: no targets given")
	}
	var results []*tlsprobe.Result
	for _, t := range fs.Args() {
		results = append(results, tlsprobe.Probe(ctx, t, tlsprobe.Options{Timeout: *timeout}))
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(results)
	}
	for _, r := range results {
		printResult(out, r)
	}
	return nil
}

func printResult(w io.Writer, r *tlsprobe.Result) {
	fmt.Fprintf(w, "== %s (%s)\n", r.Target, r.Address)
	if r.Error != "" && !r.Reachable {
		fmt.Fprintf(w, "   error: %s\n\n", r.Error)
		return
	}
	fmt.Fprintf(w, "   TLS version        %s\n", or(r.TLSVersion))
	fmt.Fprintf(w, "   cipher suite       %s\n", or(r.CipherSuite))
	fmt.Fprintf(w, "   key exchange       %s (%s)\n", or(r.Group), or(string(r.GroupClass)))
	fmt.Fprintf(w, "   PQ supported       %s %v\n", r.PQSupported, r.PQGroups)
	fmt.Fprintf(w, "   PQ preferred       %s\n", r.PQPreferred)
	fmt.Fprintf(w, "   classical accepted %s\n", r.ClassicalAccepted)
	var vs []string
	for _, v := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"} {
		vs = append(vs, v+"="+string(r.Versions[v]))
	}
	fmt.Fprintf(w, "   versions           %s\n", strings.Join(vs, " "))
	for i, c := range r.Chain {
		label := "intermediate"
		if i == 0 {
			label = "leaf"
		}
		fmt.Fprintf(w, "   cert[%d] %-12s %s | key %s | sig %s (%s) | expires %s\n",
			i, label, c.Subject, c.PublicKey, c.SignatureAlgorithm, c.SignatureClass, c.NotAfter.Format("2006-01-02"))
	}
	fmt.Fprintf(w, "   chain verified     %s %s\n", r.ChainVerified, r.VerifyError)
	for _, n := range r.Notes {
		fmt.Fprintf(w, "   note: %s\n", n)
	}
	fmt.Fprintln(w, "   handshakes:")
	for _, h := range r.Handshakes {
		detail := h.Group
		if h.Outcome != tlsprobe.Yes {
			detail = h.Error
		}
		fmt.Fprintf(w, "     %-28s %-7s %s\n", h.Name, h.Outcome, detail)
	}
	fmt.Fprintln(w)
}

func or(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
