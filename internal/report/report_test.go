package report

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/berkintekinn/qscan/internal/pqc"
	"github.com/berkintekinn/qscan/internal/score"
	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

func res(target string, pq tlsprobe.Tri, preferred tlsprobe.Tri, group string) *tlsprobe.Result {
	cls := pqc.Classical
	if preferred == tlsprobe.Yes {
		cls = pqc.Hybrid
	}
	return &tlsprobe.Result{
		Target: target, Reachable: true, TLSVersion: "TLS 1.3", Group: group, GroupClass: cls,
		PQSupported: pq, PQPreferred: preferred, ClassicalAccepted: tlsprobe.Yes, ChainVerified: tlsprobe.Yes,
		Versions: map[string]tlsprobe.Tri{"TLS 1.3": "yes", "TLS 1.2": "yes", "TLS 1.1": "no", "TLS 1.0": "no"},
		Chain: []tlsprobe.CertInfo{{Subject: "CN=" + target, Issuer: "CN=ca", SignatureAlgorithm: "ECDSA-SHA256",
			SignatureClass: pqc.Classical, PublicKey: pqc.KeyInfo{Algorithm: "ECDSA", Detail: "P-256", Class: pqc.Classical}}},
	}
}

func sample() *Report {
	return Build([]*tlsprobe.Result{
		res("pq.example", "yes", "yes", "X25519MLKEM768"),
		res("old.example", "no", "no", "X25519"),
		{Target: "down.example", Error: "dial tcp: i/o timeout", PQSupported: "unknown", PQPreferred: "unknown", ClassicalAccepted: "unknown", ChainVerified: "unknown"},
	}, score.Default(), "test")
}

func TestSummary(t *testing.T) {
	s := sample().Summary
	if s.Total != 3 || s.Reachable != 2 || s.Scored != 2 {
		t.Fatalf("counts total/reachable/scored = %d/%d/%d, want 3/2/2", s.Total, s.Reachable, s.Scored)
	}
	// (92.5 + 32.5) / 2
	if s.MeanScore == nil || *s.MeanScore != 62.5 || s.Grade != "C" {
		t.Errorf("mean = %v grade %s, want 62.5 C", s.MeanScore, s.Grade)
	}
	if s.PQPreferred != 1 || s.ClassicalOnly != 1 || s.PQUnknown != 1 {
		t.Errorf("pq counts = %d/%d/%d", s.PQPreferred, s.ClassicalOnly, s.PQUnknown)
	}
	if s.Grades["?"] != 1 {
		t.Errorf("unscored target must be counted under '?': %v", s.Grades)
	}
	if s.Findings[0].ID != "QS-KEX-001" {
		t.Errorf("high-severity finding should sort first, got %s", s.Findings[0].ID)
	}
	if got := sample().ByRisk(); got[0].Result.Target != "old.example" || got[2].Result.Target != "down.example" {
		t.Errorf("ByRisk order wrong: %s, %s, %s", got[0].Result.Target, got[1].Result.Target, got[2].Result.Target)
	}
}

func TestCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := sample().WriteCSV(&buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || len(rows[0]) != len(csvHeader) {
		t.Fatalf("got %d rows x %d cols", len(rows), len(rows[0]))
	}
	down := rows[3]
	if down[3] != "" || down[4] != "?" || down[8] != "unknown" {
		t.Errorf("unmeasured target must have empty score, grade ?, pq unknown: %v", down)
	}
}

func TestHTML(t *testing.T) {
	rep := sample()
	rep.Targets[0].Result.Target = `<script>alert(1)</script>`
	var buf bytes.Buffer
	if err := rep.WriteHTML(&buf); err != nil {
		t.Fatal(err)
	}
	h := buf.String()
	for _, want := range []string{"1 of 2 reachable targets protect traffic", "QS-KEX-001", "harvest now, decrypt later", "Methodology", "old.example"} {
		if !strings.Contains(h, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
	if strings.Contains(h, "<script>alert(1)</script>") {
		t.Error("target names must be HTML-escaped")
	}
	if strings.Contains(h, "<script src") || strings.Contains(h, "<link ") {
		t.Error("report must be self-contained")
	}
}

func TestJSONRoundTripAndDiff(t *testing.T) {
	old := sample()
	p := filepath.Join(t.TempDir(), "r.json")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.WriteJSON(f); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	loaded, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Summary.Total != 3 || *loaded.Targets[0].Assessment.Score != 92.5 {
		t.Fatalf("round trip lost data: %+v", loaded.Summary)
	}

	cur := Build([]*tlsprobe.Result{
		res("pq.example", "yes", "yes", "X25519MLKEM768"),  // unchanged
		res("old.example", "yes", "yes", "X25519MLKEM768"), // adopted PQ
		res("new.example", "no", "no", "X25519"),
	}, score.Default(), "test")
	d := Compare(loaded, cur)
	kinds := map[string]string{}
	for _, c := range d.Changes {
		kinds[c.Target] = c.Kind
	}
	want := map[string]string{"old.example": "improved", "new.example": "added", "down.example": "removed"}
	for k, v := range want {
		if kinds[k] != v {
			t.Errorf("%s: change %q, want %q (all: %v)", k, kinds[k], v, kinds)
		}
	}
	if _, ok := kinds["pq.example"]; ok {
		t.Error("unchanged target must not be listed")
	}
	if d.OldPQPreferred != 1 || d.NewPQPreferred != 2 {
		t.Errorf("pq preferred %d -> %d, want 1 -> 2", d.OldPQPreferred, d.NewPQPreferred)
	}
}

func TestLoadRejectsOtherJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.json")
	_ = os.WriteFile(p, []byte(`{"foo":1}`), 0o600)
	if _, err := Load(p); err == nil {
		t.Error("non-qscan JSON must be rejected")
	}
}
