// Package report builds and renders scan reports (JSON, CSV, HTML, text)
// and compares two reports over time.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"time"

	"github.com/berkintekinn/qscan/internal/score"
	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

// Target pairs raw measurements with their assessment.
type Target struct {
	Result     *tlsprobe.Result `json:"result"`
	Assessment score.Assessment `json:"assessment"`
}

// Summary aggregates a scan.
type Summary struct {
	Total              int              `json:"total"`
	Reachable          int              `json:"reachable"`
	Scored             int              `json:"scored"`
	MeanScore          *float64         `json:"mean_score"`
	Grade              string           `json:"grade"`
	Grades             map[string]int   `json:"grades"`
	PQPreferred        int              `json:"pq_preferred"`
	PQNotPreferred     int              `json:"pq_supported_not_preferred"`
	ClassicalOnly      int              `json:"classical_only"`
	PQUnknown          int              `json:"pq_unknown"`
	TLS13              int              `json:"tls13_enabled"`
	LegacyTLS          int              `json:"legacy_tls_enabled"`
	PQCertificates     int              `json:"pq_certificates"`
	FindingsBySeverity map[string]int   `json:"findings_by_severity"`
	Findings           []FindingSummary `json:"findings"`
}

// FindingSummary groups one finding type across targets.
type FindingSummary struct {
	score.Finding
	Count   int      `json:"count"`
	Targets []string `json:"targets"`
}

// Report is the complete, serialisable scan output.
type Report struct {
	Tool        string      `json:"tool"`
	Version     string      `json:"version"`
	GeneratedAt time.Time   `json:"generated_at"`
	Model       score.Model `json:"model"`
	Summary     Summary     `json:"summary"`
	Targets     []Target    `json:"targets"`
	Diff        *Diff       `json:"diff,omitempty"`
}

// Build assesses results and aggregates them.
func Build(results []*tlsprobe.Result, m score.Model, version string) *Report {
	rep := &Report{Tool: "qscan", Version: version, GeneratedAt: time.Now().UTC(), Model: m}
	for _, r := range results {
		rep.Targets = append(rep.Targets, Target{Result: r, Assessment: m.Assess(r)})
	}
	rep.Summary = summarize(rep.Targets, m)
	return rep
}

func summarize(ts []Target, m score.Model) Summary {
	s := Summary{Total: len(ts), Grade: "?", Grades: map[string]int{}, FindingsBySeverity: map[string]int{}}
	var sum float64
	byID := map[string]*FindingSummary{}
	for _, t := range ts {
		r, a := t.Result, t.Assessment
		if r.Reachable {
			s.Reachable++
		}
		s.Grades[a.Grade]++
		if a.Score != nil {
			s.Scored++
			sum += *a.Score
		}
		switch {
		case r.PQPreferred == tlsprobe.Yes:
			s.PQPreferred++
		case r.PQSupported == tlsprobe.Yes && r.PQPreferred == tlsprobe.No:
			s.PQNotPreferred++
		case r.PQSupported == tlsprobe.No:
			s.ClassicalOnly++
		default:
			s.PQUnknown++
		}
		if r.Versions["TLS 1.3"] == tlsprobe.Yes {
			s.TLS13++
		}
		if r.Versions["TLS 1.0"] == tlsprobe.Yes || r.Versions["TLS 1.1"] == tlsprobe.Yes {
			s.LegacyTLS++
		}
		if l := r.Leaf(); l != nil && l.PublicKey.Class.QuantumSafe() {
			s.PQCertificates++
		}
		for _, f := range a.Findings {
			s.FindingsBySeverity[string(f.Severity)]++
			fs := byID[f.ID]
			if fs == nil {
				fs = &FindingSummary{Finding: f}
				fs.Evidence = "" // per-target evidence lives on the target
				byID[f.ID] = fs
			}
			fs.Count++
			fs.Targets = append(fs.Targets, r.Target)
		}
	}
	if s.Scored > 0 {
		mean := math.Round(sum/float64(s.Scored)*10) / 10
		s.MeanScore = &mean
		s.Grade = m.Grade(mean)
	}
	for _, fs := range byID {
		s.Findings = append(s.Findings, *fs)
	}
	slices.SortFunc(s.Findings, func(a, b FindingSummary) int {
		return cmp.Or(cmp.Compare(sevRank(a.Severity), sevRank(b.Severity)), cmp.Compare(b.Count, a.Count), cmp.Compare(a.ID, b.ID))
	})
	return s
}

func sevRank(s score.Severity) int {
	return map[score.Severity]int{score.High: 0, score.Medium: 1, score.Low: 2, score.Info: 3}[s]
}

// ByRisk returns targets ordered from lowest score to highest; unscored last.
func (rep *Report) ByRisk() []Target {
	ts := slices.Clone(rep.Targets)
	slices.SortStableFunc(ts, func(a, b Target) int {
		switch {
		case a.Assessment.Score == nil && b.Assessment.Score == nil:
			return 0
		case a.Assessment.Score == nil:
			return 1
		case b.Assessment.Score == nil:
			return -1
		}
		return cmp.Compare(*a.Assessment.Score, *b.Assessment.Score)
	})
	return ts
}

// WriteJSON writes the report as indented JSON.
func (rep *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// Load reads a report previously written by WriteJSON.
func Load(path string) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep Report
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, fmt.Errorf("%s: not a qscan JSON report: %w", path, err)
	}
	if rep.Tool != "qscan" {
		return nil, fmt.Errorf("%s: not a qscan JSON report", path)
	}
	return &rep, nil
}
