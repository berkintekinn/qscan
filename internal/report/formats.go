package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

var csvHeader = []string{
	"target", "address", "reachable", "score", "grade", "tls_version", "group", "group_class",
	"pq_supported", "pq_preferred", "pq_groups", "classical_accepted",
	"tls13", "tls12", "tls11", "tls10",
	"leaf_key", "leaf_key_class", "leaf_signature", "cert_expires", "chain_verified",
	"findings", "error",
}

// WriteCSV writes one row per target. Unmeasured values are "unknown" or empty, never guessed.
func (rep *Report) WriteCSV(w io.Writer) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, t := range rep.Targets {
		r, a := t.Result, t.Assessment
		var ids []string
		for _, f := range a.Findings {
			ids = append(ids, f.ID)
		}
		leafKey, leafClass, leafSig, expires := "", "", "", ""
		if l := r.Leaf(); l != nil {
			leafKey, leafClass, leafSig, expires = l.PublicKey.String(), string(l.PublicKey.Class), l.SignatureAlgorithm, l.NotAfter.Format("2006-01-02")
		}
		row := []string{
			r.Target, r.Address, fmt.Sprint(r.Reachable), scoreStr(a.Score), a.Grade, r.TLSVersion, r.Group, string(r.GroupClass),
			string(r.PQSupported), string(r.PQPreferred), strings.Join(r.PQGroups, " "), string(r.ClassicalAccepted),
			string(r.Versions["TLS 1.3"]), string(r.Versions["TLS 1.2"]), string(r.Versions["TLS 1.1"]), string(r.Versions["TLS 1.0"]),
			leafKey, leafClass, leafSig, expires, string(r.ChainVerified),
			strings.Join(ids, " "), r.Error,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func scoreStr(s *float64) string {
	if s == nil {
		return ""
	}
	return fmt.Sprintf("%.1f", *s)
}

// WriteText prints a terminal summary ordered by risk.
func (rep *Report) WriteText(w io.Writer) error {
	s := rep.Summary
	fmt.Fprintf(w, "Quantum readiness: grade %s, mean score %s over %d scored of %d targets\n",
		s.Grade, orDash(scoreStr(s.MeanScore)), s.Scored, s.Total)
	fmt.Fprintf(w, "PQ key exchange: %d preferred, %d supported-not-preferred, %d classical-only, %d unknown\n\n",
		s.PQPreferred, s.PQNotPreferred, s.ClassicalOnly, s.PQUnknown)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tGRADE\tSCORE\tKEY EXCHANGE\tPQ SUPPORT\tTLS\tLEAF KEY\tNOTE")
	for _, t := range rep.ByRisk() {
		r, a := t.Result, t.Assessment
		leaf := "-"
		if l := r.Leaf(); l != nil {
			leaf = l.PublicKey.String()
		}
		note := ""
		if r.Error != "" && !r.Reachable {
			note = truncate(r.Error, 50)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Target, a.Grade, orDash(scoreStr(a.Score)),
			orDash(r.Group), pqSupport(r), orDash(r.TLSVersion), leaf, note)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if rep.Diff != nil {
		fmt.Fprintln(w)
		return rep.Diff.WriteText(w)
	}
	return nil
}

func pqSupport(r *tlsprobe.Result) string {
	switch r.PQSupported {
	case tlsprobe.Yes:
		return strings.Join(r.PQGroups, ",")
	case tlsprobe.No:
		return "none"
	}
	return "unknown"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
