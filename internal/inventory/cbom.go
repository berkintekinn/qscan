package inventory

import (
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/berkintekinn/qscan/internal/pqc"
)

// WriteCBOM writes the inventory as a CycloneDX 1.6 Cryptography Bill of Materials.
//
// Mapping: every distinct algorithm (family + size/curve/parameter set) becomes one
// cryptographic-asset component whose evidence lists all file:line occurrences;
// each certificate and key file becomes its own component referencing its algorithm;
// crypto libraries found in manifests become library components.
func (r *Result) WriteCBOM(w io.Writer, toolVersion string) error {
	b := cdx.NewBOM()
	b.SpecVersion = cdx.SpecVersion1_6
	b.Metadata = &cdx.Metadata{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: "qscan", Version: toolVersion,
		}}},
		Component: &cdx.Component{Type: cdx.ComponentTypeApplication, BOMRef: "root", Name: filepath.Base(filepath.Clean(r.Root))},
	}

	var comps []cdx.Component
	algIndex := map[string]int{} // bom-ref -> index in comps
	algRef := func(name, detail string, prim Primitive, class pqc.Class) string {
		ref := "crypto/algorithm/" + slug(name+"-"+detail)
		if _, ok := algIndex[ref]; !ok {
			algIndex[ref] = len(comps)
			comps = append(comps, algorithmComponent(ref, name, detail, prim, class))
		}
		return ref
	}
	addOcc := func(ref string, o Occurrence) {
		c := &comps[algIndex[ref]]
		if c.Evidence == nil {
			c.Evidence = &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{}}
		}
		line := o.Line
		*c.Evidence.Occurrences = append(*c.Evidence.Occurrences, cdx.EvidenceOccurrence{
			Location: o.File, Line: &line, AdditionalContext: o.Rule + " (" + o.Confidence + " confidence)",
		})
	}

	for _, o := range r.Occurrences {
		switch o.Kind {
		case KindSource:
			addOcc(algRef(o.Algorithm, o.Detail, o.Primitive, o.Class), o)
		case KindCertificate:
			keyRef := algRef(o.Algorithm, o.Detail, o.Primitive, keyClass(o.Algorithm))
			sigAlg, sigPrim, sigClass := signatureAlgo(o.SigAlg)
			sigRef := algRef(sigAlg, "", sigPrim, sigClass)
			ref := fmt.Sprintf("crypto/certificate/%s@%d", slug(o.File), o.Line)
			line := o.Line
			comps = append(comps, cdx.Component{
				Type: cdx.ComponentTypeCryptographicAsset, BOMRef: ref, Name: o.Subject,
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeCertificate, CertificateProperties: &cdx.CertificateProperties{
					SubjectName: o.Subject, NotValidAfter: o.NotAfter, CertificateFormat: "X.509",
					SignatureAlgorithmRef: cdx.BOMReference(sigRef), SubjectPublicKeyRef: cdx.BOMReference(keyRef),
				}},
				Evidence:   &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{{Location: o.File, Line: &line}}},
				Properties: classProps(o.Class),
			})
		case KindPublicKey, KindPrivateKey:
			keyRef := algRef(o.Algorithm, o.Detail, o.Primitive, o.Class)
			typ := cdx.RelatedCryptoMaterialTypePublicKey
			if o.Kind == KindPrivateKey {
				typ = cdx.RelatedCryptoMaterialTypePrivateKey
			}
			rcm := &cdx.RelatedCryptoMaterialProperties{Type: typ, AlgorithmRef: cdx.BOMReference(keyRef)}
			if bits := leadingInt(o.Detail); bits > 0 {
				rcm.Size = &bits
			}
			ref := fmt.Sprintf("crypto/%s/%s@%d", o.Kind, slug(o.File), o.Line)
			line := o.Line
			comps = append(comps, cdx.Component{
				Type: cdx.ComponentTypeCryptographicAsset, BOMRef: ref, Name: o.Algorithm + " " + string(o.Kind),
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial, RelatedCryptoMaterialProperties: rcm},
				Evidence:         &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{{Location: o.File, Line: &line}}},
				Properties:       classProps(o.Class),
			})
		case KindDependency:
			eco, name, _ := strings.Cut(o.Detail, ":")
			if o.Package != "" {
				name = o.Package
			}
			c := cdx.Component{Type: cdx.ComponentTypeLibrary, BOMRef: "lib/" + slug(o.Detail) + "@" + slug(o.File), Name: name,
				Version: o.Version, Description: "Provides: " + o.Algorithm, Properties: classProps(o.Class)}
			if p := purl(eco, name, o.Version); p != "" {
				c.PackageURL = p
			}
			line := o.Line
			c.Evidence = &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{{Location: o.File, Line: &line}}}
			comps = append(comps, c)
		}
	}
	b.Components = &comps
	// Encode, not EncodeVersion: the latter deep-copies via gob, which drops
	// zero-valued pointers such as nistQuantumSecurityLevel = 0.
	return cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON).SetPretty(true).Encode(b)
}

func algorithmComponent(ref, name, detail string, prim Primitive, class pqc.Class) cdx.Component {
	p := cdx.CryptoPrimitive(prim)
	if p == "" {
		p = cdx.CryptoPrimitiveUnknown
	}
	ap := &cdx.CryptoAlgorithmProperties{Primitive: p} // algorithmFamily is CycloneDX 1.7+, not 1.6
	switch {
	case strings.HasPrefix(detail, "ML-") || strings.HasPrefix(detail, "SLH-"):
		ap.ParameterSetIdentifier = detail
	case leadingInt(detail) > 0:
		ap.ParameterSetIdentifier = strconv.Itoa(leadingInt(detail))
	case detail != "":
		ap.Curve = detail
	}
	if lvl, ok := nistLevel(class, detail); ok {
		ap.NistQuantumSecurityLevel = &lvl
	}
	label := name
	if detail != "" {
		label += "-" + detail
	}
	return cdx.Component{
		Type: cdx.ComponentTypeCryptographicAsset, BOMRef: ref, Name: label,
		CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: ap},
		Properties:       classProps(class),
	}
}

// nistLevel returns the NIST PQ security category: 0 for quantum-vulnerable
// algorithms (CycloneDX: "none of the categories are met"), FIPS 203/204/205
// categories for known PQ parameter sets, and nothing when unknown.
func nistLevel(class pqc.Class, detail string) (int, bool) {
	if class == pqc.Classical {
		return 0, true
	}
	levels := map[string]int{"ML-KEM-512": 1, "ML-KEM-768": 3, "ML-KEM-1024": 5, "ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}
	if l, ok := levels[detail]; ok {
		return l, true
	}
	return 0, false
}

func keyClass(alg string) pqc.Class {
	if alg == "ML-DSA" || alg == "SLH-DSA" {
		return pqc.PostQuantum
	}
	if alg == "unknown" {
		return pqc.Unknown
	}
	return pqc.Classical
}

// signatureAlgo classifies Go's x509 signature algorithm names (e.g. SHA256-RSA, ECDSA-SHA256, ML-DSA-65).
func signatureAlgo(s string) (string, Primitive, pqc.Class) {
	switch {
	case strings.HasPrefix(s, "ML-DSA"):
		return s, Signature, pqc.PostQuantum
	case s == "" || s == "0" || strings.Contains(strings.ToLower(s), "unknown"):
		return "unknown-signature", Signature, pqc.Unknown
	}
	return s, Signature, pqc.Classical
}

func classProps(c pqc.Class) *[]cdx.Property {
	return &[]cdx.Property{{Name: "qscan:quantum-class", Value: string(c)}}
}

// purl builds a package URL (github.com/package-url/purl-spec). The version is
// omitted when unknown rather than guessed.
func purl(eco, name, version string) string {
	var p string
	switch eco {
	case "go":
		p = "pkg:golang/" + name
	case "pypi":
		p = "pkg:pypi/" + pypiName(name)
	case "npm":
		p = "pkg:npm/" + strings.ReplaceAll(name, "@", "%40")
	case "cargo":
		p = "pkg:cargo/" + name
	case "maven":
		g, a, ok := strings.Cut(name, ":")
		if !ok || g == "" {
			return "" // groupId inherited or unknown
		}
		p = "pkg:maven/" + g + "/" + a
	default:
		return ""
	}
	if version != "" {
		p += "@" + version
	}
	return p
}

var nonSlug = regexp.MustCompile(`[^a-zA-Z0-9.]+`)

func slug(s string) string {
	return strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

var leadingIntRe = regexp.MustCompile(`^\d+`)

func leadingInt(s string) int {
	n, _ := strconv.Atoi(leadingIntRe.FindString(s))
	return n
}
