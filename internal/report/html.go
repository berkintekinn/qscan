package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/berkintekinn/qscan/internal/score"
	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

//go:embed report.html.tmpl
var htmlTemplate string

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"date":      func(t time.Time) string { return t.Format("2006-01-02") },
	"datetime":  func(t time.Time) string { return t.Format("2006-01-02 15:04") },
	"score":     func(s *float64) string { return orDash(scoreStr(s)) },
	"dash":      orDash,
	"join":      strings.Join,
	"sub":       func(a, b int) int { return a - b },
	"gradeKeys": func() []string { return []string{"A", "B", "C", "D", "F", "?"} },
	"pct": func(n, total int) string {
		if total == 0 {
			return "0"
		}
		return fmt.Sprintf("%.0f", float64(n)*100/float64(total))
	},
	"tri": func(t tlsprobe.Tri) string { // CSS class for a yes/no/unknown value
		switch t {
		case tlsprobe.Yes:
			return "ok"
		case tlsprobe.No:
			return "bad"
		}
		return "unk"
	},
	"versions": func(v map[string]tlsprobe.Tri) string {
		var on []string
		for _, k := range []string{"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0"} {
			if v[k] == tlsprobe.Yes {
				on = append(on, k)
			}
		}
		if len(on) == 0 {
			return "unknown"
		}
		return strings.Join(on, ", ")
	},
	"topRisk": func(rep *Report) []Target {
		ts := rep.ByRisk()
		return ts[:min(10, len(ts))]
	},
	"topFinding": func(fs []score.Finding) *score.Finding {
		for _, sev := range []score.Severity{score.High, score.Medium, score.Low} {
			for i := range fs {
				if fs[i].Severity == sev {
					return &fs[i]
				}
			}
		}
		return nil
	},
	"verdict": verdict,
}).Parse(htmlTemplate))

// verdict is the one-sentence, non-technical headline.
func verdict(s Summary) string {
	if s.Reachable == 0 {
		return "No target could be measured."
	}
	switch {
	case s.PQPreferred == s.Reachable:
		return fmt.Sprintf("All %d reachable targets already protect traffic against future quantum decryption.", s.Reachable)
	case s.PQPreferred == 0:
		return fmt.Sprintf("None of the %d reachable targets protect traffic against future quantum decryption.", s.Reachable)
	}
	return fmt.Sprintf("%d of %d reachable targets protect traffic against future quantum decryption.", s.PQPreferred, s.Reachable)
}

// WriteHTML renders the self-contained HTML report.
func (rep *Report) WriteHTML(w io.Writer) error {
	return tmpl.Execute(w, rep)
}
