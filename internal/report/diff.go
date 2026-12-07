package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"
)

// Change is how one target moved between two scans.
type Change struct {
	Target      string   `json:"target"`
	Kind        string   `json:"kind"` // improved, regressed, changed, added, removed
	OldScore    *float64 `json:"old_score"`
	NewScore    *float64 `json:"new_score"`
	OldGrade    string   `json:"old_grade"`
	NewGrade    string   `json:"new_grade"`
	OldExchange string   `json:"old_key_exchange"`
	NewExchange string   `json:"new_key_exchange"`
}

// Diff compares a baseline report with the current one.
type Diff struct {
	BaselineAt     time.Time `json:"baseline_generated_at"`
	OldMean        *float64  `json:"old_mean_score"`
	NewMean        *float64  `json:"new_mean_score"`
	OldPQPreferred int       `json:"old_pq_preferred"`
	NewPQPreferred int       `json:"new_pq_preferred"`
	Changes        []Change  `json:"changes"` // only targets whose score, grade or key exchange changed
}

// Compare computes what changed from old to cur. Targets are matched by name.
// Scores from different scoring models are still compared, so keep the model fixed
// when tracking progress over time.
func Compare(old, cur *Report) *Diff {
	d := &Diff{BaselineAt: old.GeneratedAt, OldMean: old.Summary.MeanScore, NewMean: cur.Summary.MeanScore,
		OldPQPreferred: old.Summary.PQPreferred, NewPQPreferred: cur.Summary.PQPreferred}
	prev := map[string]Target{}
	for _, t := range old.Targets {
		prev[strings.ToLower(t.Result.Target)] = t
	}
	seen := map[string]bool{}
	for _, t := range cur.Targets {
		key := strings.ToLower(t.Result.Target)
		seen[key] = true
		o, ok := prev[key]
		if !ok {
			d.Changes = append(d.Changes, change("added", t.Result.Target, nil, &t))
			continue
		}
		c := change("", t.Result.Target, &o, &t)
		switch {
		case c.OldScore != nil && c.NewScore != nil && *c.NewScore > *c.OldScore:
			c.Kind = "improved"
		case c.OldScore != nil && c.NewScore != nil && *c.NewScore < *c.OldScore:
			c.Kind = "regressed"
		case c.OldGrade != c.NewGrade || c.OldExchange != c.NewExchange:
			c.Kind = "changed"
		default:
			continue
		}
		d.Changes = append(d.Changes, c)
	}
	for _, t := range old.Targets {
		if !seen[strings.ToLower(t.Result.Target)] {
			d.Changes = append(d.Changes, change("removed", t.Result.Target, &t, nil))
		}
	}
	return d
}

func change(kind, target string, o, n *Target) Change {
	c := Change{Target: target, Kind: kind}
	if o != nil {
		c.OldScore, c.OldGrade, c.OldExchange = o.Assessment.Score, o.Assessment.Grade, o.Result.Group
	}
	if n != nil {
		c.NewScore, c.NewGrade, c.NewExchange = n.Assessment.Score, n.Assessment.Grade, n.Result.Group
	}
	return c
}

// WriteText prints the diff for terminals.
func (d *Diff) WriteText(w io.Writer) error {
	fmt.Fprintf(w, "Since baseline (%s): mean score %s -> %s, PQ preferred %d -> %d\n",
		d.BaselineAt.Format("2006-01-02"), orDash(scoreStr(d.OldMean)), orDash(scoreStr(d.NewMean)), d.OldPQPreferred, d.NewPQPreferred)
	if len(d.Changes) == 0 {
		fmt.Fprintln(w, "No target changed.")
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tCHANGE\tSCORE\tGRADE\tKEY EXCHANGE")
	for _, c := range d.Changes {
		fmt.Fprintf(tw, "%s\t%s\t%s -> %s\t%s -> %s\t%s -> %s\n", c.Target, c.Kind,
			orDash(scoreStr(c.OldScore)), orDash(scoreStr(c.NewScore)), orDash(c.OldGrade), orDash(c.NewGrade),
			orDash(c.OldExchange), orDash(c.NewExchange))
	}
	return tw.Flush()
}
