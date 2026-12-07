package score

import (
	"fmt"
	"strings"
	"time"

	"github.com/berkintekinn/qscan/internal/pqc"
	"github.com/berkintekinn/qscan/internal/tlsprobe"
)

// Severity orders findings for triage.
type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
	Info   Severity = "info"
)

// Finding is one observation with its impact and remediation.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Evidence string   `json:"evidence"`
	Why      string   `json:"why"`
	Fix      string   `json:"fix"`
}

const enableHybrid = "Enable the X25519MLKEM768 hybrid group (RFC 10024) on the TLS terminator: for example OpenSSL 3.5 or later, " +
	"BoringSSL/AWS-LC, Go 1.24 or later, or the CDN/load-balancer PQ setting. Keep X25519 as fallback for older clients."

// findings derives findings from measurements only; unmeasured facts produce no claim.
func findings(r *tlsprobe.Result) []Finding {
	var out []Finding
	add := func(f Finding) { out = append(out, f) }
	if !r.Reachable {
		add(Finding{"QS-SCAN-001", Info, "Target could not be measured", r.Error,
			"No TLS handshake completed, so nothing about this endpoint is known.",
			"Check the hostname, port and network path, then rescan."})
		return out
	}

	switch {
	case r.PQPreferred == tlsprobe.Yes:
		add(Finding{"QS-KEX-000", Info, "Post-quantum key exchange in use", "negotiated " + r.Group,
			"Traffic is protected against harvest-now-decrypt-later: recording it today does not let a future quantum computer decrypt it.",
			"No action. Keep the TLS library current as PQ group support evolves."})
	case r.PQSupported == tlsprobe.Yes && r.PQPreferred == tlsprobe.No:
		add(Finding{"QS-KEX-002", Medium, "Post-quantum key exchange supported but not preferred",
			fmt.Sprintf("supports %s, but chose %s when the client also offered classical groups", strings.Join(r.PQGroups, ", "), r.Group),
			"Browsers offer both PQ and classical groups; this server picks the classical one, so real-world traffic is still exposed to harvest-now-decrypt-later.",
			"Change the server's group preference order to put X25519MLKEM768 before X25519."})
	case r.PQSupported == tlsprobe.No:
		evidence := "negotiated " + orUnknown(r.Group) + "; every PQ-only handshake was refused"
		if r.Versions["TLS 1.3"] == tlsprobe.No {
			evidence = "negotiated " + orUnknown(r.Group) + " over " + orUnknown(r.TLSVersion) + "; without TLS 1.3 no PQ group can be negotiated"
		}
		add(Finding{"QS-KEX-001", High, "No post-quantum key exchange", evidence,
			"Session keys come from classical (EC)DH only. An adversary who records this traffic now can decrypt it once a cryptographically relevant quantum computer exists (harvest now, decrypt later). NIST IR 8547 prioritises key establishment for exactly this reason.",
			enableHybrid})
	case r.PQSupported == tlsprobe.Yes:
		add(Finding{"QS-SCAN-002", Info, "Post-quantum support confirmed, preference not measured",
			"supports " + strings.Join(r.PQGroups, ", ") + "; the browser-like default handshake did not produce a usable answer",
			"Whether real clients get PQ protection depends on the server's preference, which was not measured, so the score is withheld.",
			"Rescan with a longer --timeout."})
	default:
		add(Finding{"QS-SCAN-002", Info, "Post-quantum support could not be determined", "PQ-only handshakes timed out or failed ambiguously",
			"The score is withheld because the most important property was not measured.", "Rescan with a longer --timeout."})
	}

	switch {
	case r.Versions["TLS 1.3"] == tlsprobe.No:
		add(Finding{"QS-PROTO-001", High, "TLS 1.3 not supported", "highest version: " + orUnknown(r.TLSVersion),
			"Hybrid post-quantum groups are defined only for TLS 1.3 (RFC 10024), so this endpoint cannot adopt PQ key exchange without upgrading.",
			"Enable TLS 1.3 on the server or terminator, then enable X25519MLKEM768."})
	case r.Versions["TLS 1.0"] == tlsprobe.Yes || r.Versions["TLS 1.1"] == tlsprobe.Yes:
		var on []string
		for _, v := range []string{"TLS 1.0", "TLS 1.1"} {
			if r.Versions[v] == tlsprobe.Yes {
				on = append(on, v)
			}
		}
		add(Finding{"QS-PROTO-002", Low, "Legacy TLS versions enabled", strings.Join(on, ", ") + " accepted",
			"TLS 1.0/1.1 are deprecated (RFC 8996) and offer no PQ key exchange; clients that fall back to them get purely classical, weaker protection.",
			"Disable TLS 1.0 and 1.1 unless a documented legacy client requires them."})
	}

	if leaf := r.Leaf(); leaf != nil {
		switch leaf.PublicKey.Class {
		case pqc.PostQuantum:
			add(Finding{"QS-CERT-000", Info, "Post-quantum certificate", "leaf key " + leaf.PublicKey.String(),
				"Server authentication resists quantum forgery.", "No action."})
		case pqc.Classical:
			add(Finding{"QS-CERT-001", Low, "Quantum-vulnerable certificate (expected today)",
				fmt.Sprintf("leaf key %s, signature %s", leaf.PublicKey, leaf.SignatureAlgorithm),
				"A quantum computer could forge this signature, but only at connection time; there is no harvest-now risk for authentication. Public CAs do not issue ML-DSA certificates yet. NIST IR 8547 deprecates RSA/ECDSA/EdDSA after 2030 and disallows them after 2035.",
				"Inventory where this certificate and key are used, shorten renewal cycles (crypto agility), and plan an ML-DSA migration once CAs and browsers support it."})
		}
		if weakChain(r) {
			add(Finding{"QS-CERT-002", High, "Classically weak certificate crypto", "RSA key under 2048 bits or MD5/SHA-1 signature in chain",
				"This is breakable without a quantum computer.", "Reissue with RSA-2048+ or ECDSA P-256 and SHA-256 or stronger."})
		}
		if r.ChainVerified == tlsprobe.No {
			add(Finding{"QS-CERT-003", Medium, "Certificate chain does not verify", r.VerifyError,
				"Clients will reject or warn on this certificate; it also hides which trust path is in use.",
				"Serve a complete chain from a trusted CA that matches the hostname and is within its validity period."})
		} else if days := time.Until(leaf.NotAfter).Hours() / 24; days < 30 {
			add(Finding{"QS-CERT-004", Low, "Certificate expires soon", fmt.Sprintf("expires %s (%.0f days)", leaf.NotAfter.Format("2006-01-02"), days),
				"Expiry outages are a sign of manual certificate handling, which slows any future algorithm migration.",
				"Automate issuance and renewal (for example ACME)."})
		}
	}
	return out
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
