// Package score turns TLS measurements into a quantum-readiness score,
// grade and actionable findings. The model is documented in default.yaml.
package score

import (
	_ "embed"
	"fmt"
	"math"
	"os"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/berkintekinn/qscan/internal/pqc"
	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

//go:embed default.yaml
var defaultYAML []byte

// Model holds weights and per-state points; see default.yaml for rationale.
type Model struct {
	Weights struct {
		KeyExchange float64 `yaml:"key_exchange" json:"key_exchange"`
		Certificate float64 `yaml:"certificate" json:"certificate"`
		Protocol    float64 `yaml:"protocol" json:"protocol"`
	} `yaml:"weights" json:"weights"`
	KeyExchange struct {
		PQPreferred             float64 `yaml:"pq_preferred" json:"pq_preferred"`
		PQSupportedNotPreferred float64 `yaml:"pq_supported_not_preferred" json:"pq_supported_not_preferred"`
		ClassicalOnly           float64 `yaml:"classical_only" json:"classical_only"`
	} `yaml:"key_exchange" json:"key_exchange"`
	Protocol struct {
		TLS13NoLegacy   float64 `yaml:"tls13_no_legacy" json:"tls13_no_legacy"`
		TLS13WithLegacy float64 `yaml:"tls13_with_legacy" json:"tls13_with_legacy"`
		TLS12Max        float64 `yaml:"tls12_max" json:"tls12_max"`
		Older           float64 `yaml:"older" json:"older"`
	} `yaml:"protocol" json:"protocol"`
	Certificate struct {
		PostQuantum     float64 `yaml:"post_quantum" json:"post_quantum"`
		ClassicalStrong float64 `yaml:"classical_strong" json:"classical_strong"`
		ClassicalWeak   float64 `yaml:"classical_weak" json:"classical_weak"`
	} `yaml:"certificate" json:"certificate"`
	Grades map[string]float64 `yaml:"grades" json:"grades"`
}

// Default returns the built-in model.
func Default() Model {
	m, err := parse(defaultYAML)
	if err != nil {
		panic("embedded default.yaml is invalid: " + err.Error())
	}
	return m
}

// Load reads a model from a YAML file. Fields missing from the file keep their defaults.
func Load(path string) (Model, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Model{}, err
	}
	m := Default()
	if err := yaml.Unmarshal(b, &m); err != nil {
		return Model{}, fmt.Errorf("%s: %w", path, err)
	}
	return m, m.validate()
}

func parse(b []byte) (Model, error) {
	var m Model
	if err := yaml.Unmarshal(b, &m); err != nil {
		return m, err
	}
	return m, m.validate()
}

func (m Model) validate() error {
	w := m.Weights
	if w.KeyExchange < 0 || w.Certificate < 0 || w.Protocol < 0 || w.KeyExchange+w.Certificate+w.Protocol == 0 {
		return fmt.Errorf("weights must be non-negative and not all zero")
	}
	for _, g := range []string{"A", "B", "C", "D"} {
		if _, ok := m.Grades[g]; !ok {
			return fmt.Errorf("grades: missing threshold for %s", g)
		}
	}
	return nil
}

// Component is one scored part of the assessment.
type Component struct {
	Name   string   `json:"name"`
	State  string   `json:"state"`
	Points *float64 `json:"points"` // nil when not measured
	Weight float64  `json:"weight"`
}

// Assessment is the scored view of one probe result.
type Assessment struct {
	Score      *float64    `json:"score"` // nil when the key exchange could not be measured
	Grade      string      `json:"grade"` // A-F, or "?" when unscored
	Partial    bool        `json:"partial,omitempty"`
	Components []Component `json:"components"`
	Findings   []Finding   `json:"findings"`
}

// Assess scores one result.
func (m Model) Assess(r *tlsprobe.Result) Assessment {
	a := Assessment{Grade: "?", Findings: findings(r)}
	kex, kexState := m.keyExchange(r)
	proto, protoState := m.protocol(r)
	cert, certState := m.certificate(r)
	a.Components = []Component{
		{"key_exchange", kexState, kex, m.Weights.KeyExchange},
		{"protocol", protoState, proto, m.Weights.Protocol},
		{"certificate", certState, cert, m.Weights.Certificate},
	}
	if kex == nil {
		return a // the dominant risk is unknown: refuse to produce a misleading number
	}
	var sum, wsum float64
	for _, c := range a.Components {
		if c.Points == nil {
			a.Partial = true
			continue
		}
		sum += *c.Points * c.Weight
		wsum += c.Weight
	}
	s := math.Round(sum/wsum*10) / 10
	a.Score = &s
	a.Grade = m.Grade(s)
	return a
}

// Grade maps a score to A-F using the model thresholds.
func (m Model) Grade(s float64) string {
	for _, g := range []string{"A", "B", "C", "D"} {
		if s >= m.Grades[g] {
			return g
		}
	}
	return "F"
}

func pts(v float64) *float64 { return &v }

func (m Model) keyExchange(r *tlsprobe.Result) (*float64, string) {
	switch {
	case r.PQPreferred == tlsprobe.Yes:
		return pts(m.KeyExchange.PQPreferred), "pq_preferred"
	case r.PQSupported == tlsprobe.Yes && r.PQPreferred == tlsprobe.No:
		return pts(m.KeyExchange.PQSupportedNotPreferred), "pq_supported_not_preferred"
	case r.PQSupported == tlsprobe.No:
		return pts(m.KeyExchange.ClassicalOnly), "classical_only"
	}
	return nil, "unknown"
}

func (m Model) protocol(r *tlsprobe.Result) (*float64, string) {
	v := r.Versions
	legacy := v["TLS 1.0"] == tlsprobe.Yes || v["TLS 1.1"] == tlsprobe.Yes
	switch {
	case v["TLS 1.3"] == tlsprobe.Yes && legacy:
		return pts(m.Protocol.TLS13WithLegacy), "tls13_with_legacy"
	case v["TLS 1.3"] == tlsprobe.Yes && v["TLS 1.0"] == tlsprobe.No && v["TLS 1.1"] == tlsprobe.No:
		return pts(m.Protocol.TLS13NoLegacy), "tls13_no_legacy"
	case v["TLS 1.3"] == tlsprobe.No && v["TLS 1.2"] == tlsprobe.Yes:
		return pts(m.Protocol.TLS12Max), "tls12_max"
	case v["TLS 1.3"] == tlsprobe.No && v["TLS 1.2"] == tlsprobe.No && legacy:
		return pts(m.Protocol.Older), "older"
	}
	return nil, "unknown"
}

func (m Model) certificate(r *tlsprobe.Result) (*float64, string) {
	leaf := r.Leaf()
	if leaf == nil || leaf.PublicKey.Class == pqc.Unknown {
		return nil, "unknown"
	}
	if weakChain(r) {
		return pts(m.Certificate.ClassicalWeak), "classical_weak"
	}
	if leaf.PublicKey.Class == pqc.PostQuantum {
		return pts(m.Certificate.PostQuantum), "post_quantum"
	}
	return pts(m.Certificate.ClassicalStrong), "classical_strong"
}

// weakChain reports classically weak crypto: RSA under 2048 bits on the leaf,
// or an MD5/SHA-1 signature on any served certificate except self-signed roots
// (a trust anchor's self-signature is never checked, so its hash does not matter).
func weakChain(r *tlsprobe.Result) bool {
	leaf := r.Leaf()
	if leaf.PublicKey.Algorithm == "RSA" && leaf.PublicKey.Bits < 2048 {
		return true
	}
	return slices.ContainsFunc(r.Chain, func(c tlsprobe.CertInfo) bool { return c.WeakSignature && c.Subject != c.Issuer })
}
