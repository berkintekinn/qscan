package inventory

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/berkintekinn/qscan/internal/pqc"
)

// scanKeyMaterial finds certificates and keys: PEM blocks in any file, DER
// certificates by extension, and OpenSSH public keys. Only metadata is kept.
func scanKeyMaterial(rel string, data []byte) []Occurrence {
	var out []Occurrence
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		out = append(out, scanPEM(rel, data)...)
	}
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".der", ".cer", ".crt":
		if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----")) {
			if c, err := x509.ParseCertificate(data); err == nil {
				out = append(out, certOccurrence(rel, 1, c))
			}
		}
	}
	out = append(out, scanSSHKeys(rel, data)...)
	return out
}

func scanPEM(rel string, data []byte) []Occurrence {
	var out []Occurrence
	lc := lineCounter{data: data, line: 1}
	rest := data
	for range maxPEMBlocks {
		start := bytes.Index(rest, []byte("-----BEGIN "))
		if start < 0 {
			return out
		}
		line := lc.at(len(data) - len(rest) + start)
		block, next := pem.Decode(rest[start:])
		if block == nil {
			rest = rest[start+len("-----BEGIN "):] // malformed or truncated; keep looking
			continue
		}
		rest = next
		if o, ok := pemOccurrence(rel, line, block); ok {
			out = append(out, o)
		}
	}
	return out // shortcut: candidates past maxPEMBlocks are ignored; raise it if real bundles hit it
}

// maxPEMBlocks bounds work on one file (a full CA bundle has a few hundred blocks).
const maxPEMBlocks = 1024

// lineCounter maps increasing byte offsets to 1-based line numbers in linear total time.
type lineCounter struct {
	data      []byte
	pos, line int
}

func (c *lineCounter) at(off int) int {
	if off > c.pos {
		c.line += bytes.Count(c.data[c.pos:off], []byte("\n"))
		c.pos = off
	}
	return c.line
}

func pemOccurrence(rel string, line int, b *pem.Block) (Occurrence, bool) {
	o := Occurrence{File: rel, Line: line, Rule: "pem-" + strings.ToLower(strings.ReplaceAll(b.Type, " ", "-")), Confidence: "high"}
	var pub any
	switch b.Type {
	case "CERTIFICATE":
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return o, false
		}
		return certOccurrence(rel, line, c), true
	case "PUBLIC KEY":
		o.Kind = KindPublicKey
		pub, _ = x509.ParsePKIXPublicKey(b.Bytes)
	case "RSA PUBLIC KEY":
		o.Kind = KindPublicKey
		pub, _ = x509.ParsePKCS1PublicKey(b.Bytes)
	case "PRIVATE KEY":
		o.Kind = KindPrivateKey
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			pub = publicOf(k)
		}
	case "RSA PRIVATE KEY":
		o.Kind = KindPrivateKey
		if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			pub = &k.PublicKey
		} else { // e.g. legacy encrypted PEM: the block type still names the algorithm
			return keyOcc(o, algRSA, "encrypted or unparsed"), true
		}
	case "EC PRIVATE KEY":
		o.Kind = KindPrivateKey
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			pub = &k.PublicKey
		} else {
			return keyOcc(o, algEC, "encrypted or unparsed"), true
		}
	case "DSA PRIVATE KEY":
		o.Kind = KindPrivateKey
		return keyOcc(o, algDSA, ""), true
	case "ENCRYPTED PRIVATE KEY":
		// PKCS#8 encrypts the algorithm identifier too, so the algorithm cannot be known.
		o.Kind = KindPrivateKey
		return keyOcc(o, algo{"unknown", "", pqc.Unknown}, "encrypted PKCS#8"), true
	case "OPENSSH PRIVATE KEY":
		o.Kind = KindPrivateKey
		a, detail := opensshKeyType(b.Bytes)
		return keyOcc(o, a, detail), true
	default:
		return o, false // CSRs, parameters and other blocks are not assets we classify
	}
	if pub == nil {
		return keyOcc(o, algo{"unknown", "", pqc.Unknown}, "unparsed "+strings.ToLower(b.Type)), true
	}
	k := pqc.ClassifyPublicKey(pub)
	return keyOcc(o, algoForKey(k), keyDetail(k)), true
}

func keyOcc(o Occurrence, a algo, detail string) Occurrence {
	o.Algorithm, o.Primitive, o.Class, o.Detail = a.Name, a.Primitive, a.Class, detail
	return o
}

func publicOf(k any) any {
	if s, ok := k.(interface{ Public() crypto.PublicKey }); ok {
		return s.Public()
	}
	return nil
}

func algoForKey(k pqc.KeyInfo) algo {
	switch k.Algorithm {
	case "RSA":
		return algRSA
	case "ECDSA":
		return algECDSA
	case "Ed25519":
		return algEd25519
	case "ML-DSA":
		return algMLDSA
	}
	return algo{k.Algorithm, "", k.Class}
}

func keyDetail(k pqc.KeyInfo) string {
	switch {
	case k.Algorithm == "RSA":
		return fmt.Sprintf("%d bits", k.Bits)
	case k.Detail != "":
		return k.Detail
	}
	return ""
}

func certOccurrence(rel string, line int, c *x509.Certificate) Occurrence {
	k := pqc.ClassifyPublicKey(c.PublicKey)
	o := keyOcc(Occurrence{File: rel, Line: line, Kind: KindCertificate, Rule: "x509-certificate", Confidence: "high",
		Subject: c.Subject.String(), NotAfter: c.NotAfter.UTC().Format(time.RFC3339), SigAlg: c.SignatureAlgorithm.String()},
		algoForKey(k), keyDetail(k))
	// A certificate is only as quantum-safe as both its key and the signature on it.
	if pqc.ClassifySignature(c.SignatureAlgorithm) == pqc.Classical {
		o.Class = pqc.Classical
	}
	return o
}

// opensshKeyType reads the key type from the unencrypted public-key section of
// an "openssh-key-v1" private key (PROTOCOL.key in OpenSSH). No secret is parsed.
func opensshKeyType(b []byte) (algo, string) {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		return algo{"unknown", "", pqc.Unknown}, "unparsed openssh key"
	}
	r := b[len(magic):]
	for range 3 { // ciphername, kdfname, kdfoptions
		if _, r = sshString(r); r == nil {
			return algo{"unknown", "", pqc.Unknown}, "unparsed openssh key"
		}
	}
	if len(r) < 4 {
		return algo{"unknown", "", pqc.Unknown}, "unparsed openssh key"
	}
	pubBlob, _ := sshString(r[4:]) // skip number of keys
	return sshPublicKey(pubBlob)
}

// sshString reads one RFC 4251 string; it returns nil rest on malformed input.
func sshString(b []byte) ([]byte, []byte) {
	if len(b) < 4 {
		return nil, nil
	}
	n := binary.BigEndian.Uint32(b)
	if int64(n) > int64(len(b)-4) {
		return nil, nil
	}
	return b[4 : 4+n], b[4+n:]
}

// sshPublicKey classifies an SSH wire-format public key blob (RFC 4253 Sec. 6.6).
func sshPublicKey(blob []byte) (algo, string) {
	typ, rest := sshString(blob)
	switch t := string(typ); {
	case t == "ssh-rsa":
		_, rest = sshString(rest) // e
		n, _ := sshString(rest)
		if len(n) == 0 {
			return algo{"unknown", "", pqc.Unknown}, "unparsed ssh key"
		}
		return algRSA, fmt.Sprintf("%d bits", new(big.Int).SetBytes(n).BitLen())
	case t == "ssh-dss":
		return algDSA, ""
	case strings.HasPrefix(t, "ecdsa-sha2-") || strings.HasPrefix(t, "sk-ecdsa-sha2-"):
		return algECDSA, strings.TrimSuffix(t[strings.LastIndex(t, "-")+1:], "@openssh.com")
	case t == "ssh-ed25519" || t == "sk-ssh-ed25519@openssh.com":
		return algEd25519, ""
	case t == "":
		return algo{"unknown", "", pqc.Unknown}, "unparsed ssh key"
	default:
		return algo{"unknown", "", pqc.Unknown}, t
	}
}

var sshPubRe = regexp.MustCompile(`(?m)(?:^|\s)((?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|sk-ecdsa-sha2-nistp256@openssh\.com|sk-ssh-ed25519@openssh\.com) (AAAA[A-Za-z0-9+/]+=*))`)

// scanSSHKeys finds OpenSSH public keys (authorized_keys, *.pub, known_hosts, embedded strings).
func scanSSHKeys(rel string, data []byte) []Occurrence {
	var out []Occurrence
	lc := lineCounter{data: data, line: 1}
	for _, m := range sshPubRe.FindAllSubmatchIndex(data, -1) {
		blob, err := base64.StdEncoding.DecodeString(string(data[m[4]:m[5]]))
		if err != nil {
			continue
		}
		a, detail := sshPublicKey(blob)
		line := lc.at(m[2])
		out = append(out, keyOcc(Occurrence{File: rel, Line: line, Kind: KindPublicKey, Rule: "ssh-public-key", Confidence: "high"}, a, detail))
	}
	return out
}
