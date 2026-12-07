package inventory

import (
	"regexp"
	"strings"

	"github.com/berkintekinn/qscan/internal/pqc"
)

// Primitive follows CycloneDX cryptoProperties.algorithmProperties.primitive values.
type Primitive string

const (
	Signature Primitive = "signature"
	KeyAgree  Primitive = "key-agree"
	PKE       Primitive = "pke"
	KEM       Primitive = "kem"
	Other     Primitive = "other" // e.g. an elliptic curve used for unspecified operations
)

// algo is a normalised algorithm family.
type algo struct {
	Name      string
	Primitive Primitive
	Class     pqc.Class
}

var (
	algRSA     = algo{"RSA", PKE, pqc.Classical} // RSA covers signatures and encryption; refined per rule
	algRSASig  = algo{"RSA", Signature, pqc.Classical}
	algRSAEnc  = algo{"RSA", PKE, pqc.Classical}
	algECDSA   = algo{"ECDSA", Signature, pqc.Classical}
	algECDH    = algo{"ECDH", KeyAgree, pqc.Classical}
	algEC      = algo{"EC", Other, pqc.Classical}
	algDH      = algo{"DH", KeyAgree, pqc.Classical}
	algDSA     = algo{"DSA", Signature, pqc.Classical}
	algEd25519 = algo{"Ed25519", Signature, pqc.Classical}
	algEd448   = algo{"Ed448", Signature, pqc.Classical}
	algX25519  = algo{"X25519", KeyAgree, pqc.Classical}
	algX448    = algo{"X448", KeyAgree, pqc.Classical}
	algMLKEM   = algo{"ML-KEM", KEM, pqc.PostQuantum}
	algMLDSA   = algo{"ML-DSA", Signature, pqc.PostQuantum}
	algSLHDSA  = algo{"SLH-DSA", Signature, pqc.PostQuantum}
)

// rule matches one source-code pattern. Group 1 of the regexp, when present, is
// passed to resolve to pick the algorithm (e.g. the string in getInstance("EC")).
type rule struct {
	ID       string
	Langs    []string // empty = all source languages
	Re       *regexp.Regexp
	Alg      algo                        // used when resolve is nil
	Resolve  func(m string) (algo, bool) // maps the captured name to an algorithm
	IsImport bool                        // weaker evidence; reported only if no call matched in the file
	Detail   func(m []string) string     // optional: parameter set or curve taken from the match
}

// mlkemParams turns a captured "768" into "ML-KEM-768".
func mlkemParams(m []string) string { return "ML-KEM-" + m[1] }

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

// byName maps library-specific algorithm names to families.
func byName(m string) (algo, bool) {
	s := strings.ToLower(m)
	switch {
	case strings.Contains(s, "ml-kem") || strings.Contains(s, "mlkem") || strings.Contains(s, "kyber"):
		return algMLKEM, true
	case strings.Contains(s, "ml-dsa") || strings.Contains(s, "mldsa") || strings.Contains(s, "dilithium"):
		return algMLDSA, true
	case strings.Contains(s, "slh-dsa") || strings.Contains(s, "sphincs"):
		return algSLHDSA, true
	case strings.Contains(s, "ecdsa"):
		return algECDSA, true
	case strings.Contains(s, "ecdh"):
		return algECDH, true
	case strings.Contains(s, "ed25519") || s == "eddsa":
		return algEd25519, true
	case strings.Contains(s, "ed448"):
		return algEd448, true
	case strings.Contains(s, "x25519") || s == "xdh":
		return algX25519, true
	case strings.Contains(s, "x448"):
		return algX448, true
	case strings.Contains(s, "rsa-oaep") || strings.HasPrefix(s, "rsa/"):
		return algRSAEnc, true
	case strings.Contains(s, "rsa"):
		return algRSASig, true
	case strings.Contains(s, "dsa"):
		return algDSA, true
	case s == "ec":
		return algEC, true
	case s == "dh" || strings.Contains(s, "diffiehellman"):
		return algDH, true
	}
	return algo{}, false
}

// jwtAlg maps JOSE "alg" values (RFC 7518) to families.
func jwtAlg(m string) (algo, bool) {
	switch m[:2] {
	case "RS", "PS":
		return algRSASig, true
	case "ES":
		return algECDSA, true
	}
	return algo{}, false
}

var rules = []rule{
	// --- Go (crypto/*, x/crypto, crypto/mlkem, crypto/mldsa)
	{ID: "go-rsa-call", Langs: []string{"go"}, Re: re(`\brsa\.(GenerateKey|GenerateMultiPrimeKey|SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(`), Alg: algRSASig},
	{ID: "go-rsa-enc", Langs: []string{"go"}, Re: re(`\brsa\.(EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\(`), Alg: algRSAEnc},
	{ID: "go-ecdsa-call", Langs: []string{"go"}, Re: re(`\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(`), Alg: algECDSA},
	{ID: "go-ecdh-call", Langs: []string{"go"}, Re: re(`\becdh\.(P256|P384|P521)\(\)`), Alg: algECDH},
	{ID: "go-x25519-call", Langs: []string{"go"}, Re: re(`\becdh\.X25519\(\)|\bcurve25519\.(X25519|ScalarMult|ScalarBaseMult)\(`), Alg: algX25519},
	{ID: "go-elliptic-curve", Langs: []string{"go"}, Re: re(`\belliptic\.(P224|P256|P384|P521)\(\)`), Alg: algEC},
	{ID: "go-ed25519-call", Langs: []string{"go"}, Re: re(`\bed25519\.(GenerateKey|Sign|Verify|VerifyWithOptions|NewKeyFromSeed)\(`), Alg: algEd25519},
	{ID: "go-dsa-call", Langs: []string{"go"}, Re: re(`\bdsa\.(GenerateKey|GenerateParameters|Sign|Verify)\(`), Alg: algDSA},
	{ID: "go-mlkem-call", Langs: []string{"go"}, Re: re(`\bmlkem\.(?:GenerateKey|NewEncapsulationKey|NewDecapsulationKey)(768|1024)\(`), Alg: algMLKEM, Detail: mlkemParams},
	{ID: "go-mldsa-call", Langs: []string{"go"}, Re: re(`\bmldsa\.(GenerateKey|NewPrivateKey|NewPublicKey|Verify)\(`), Alg: algMLDSA},
	{ID: "go-import", Langs: []string{"go"}, IsImport: true, Re: re(`"(crypto/rsa|crypto/ecdsa|crypto/ecdh|crypto/dsa|crypto/ed25519|crypto/elliptic|crypto/mlkem|crypto/mldsa|golang\.org/x/crypto/curve25519)"`),
		Resolve: func(m string) (algo, bool) {
			return map[string]algo{"crypto/rsa": algRSA, "crypto/ecdsa": algECDSA, "crypto/ecdh": algECDH, "crypto/dsa": algDSA,
				"crypto/ed25519": algEd25519, "crypto/elliptic": algEC, "crypto/mlkem": algMLKEM, "crypto/mldsa": algMLDSA,
				"golang.org/x/crypto/curve25519": algX25519}[m], true
		}},

	// --- Python (pyca/cryptography, PyCryptodome, paramiko)
	{ID: "py-cryptography-generate", Langs: []string{"python"}, Re: re(`\b(rsa|dsa|ec)\.generate_private_key\(`),
		Resolve: func(m string) (algo, bool) {
			return map[string]algo{"rsa": algRSA, "dsa": algDSA, "ec": algEC}[m], true
		}},
	{ID: "py-cryptography-ec", Langs: []string{"python"}, Re: re(`\bec\.(ECDSA|ECDH)\(`), Resolve: byName},
	{ID: "py-cryptography-dh", Langs: []string{"python"}, Re: re(`\bdh\.generate_parameters\(`), Alg: algDH},
	{ID: "py-cryptography-edx", Langs: []string{"python"}, Re: re(`\b(Ed25519|Ed448|X25519|X448)Private[Kk]ey\.(generate|from_private_bytes)\(`), Resolve: byName},
	{ID: "py-rsa-padding", Langs: []string{"python"}, Re: re(`\bpadding\.(OAEP|PSS|PKCS1v15)\(`), Resolve: func(m string) (algo, bool) {
		if m == "OAEP" {
			return algRSAEnc, true
		}
		return algRSASig, true
	}},
	{ID: "py-pycryptodome", Langs: []string{"python"}, Re: re(`\b(RSA|ECC|DSA)\.(generate|construct|import_key|importKey)\(`),
		Resolve: func(m string) (algo, bool) {
			return map[string]algo{"RSA": algRSA, "ECC": algEC, "DSA": algDSA}[m], true
		}},
	{ID: "py-pycryptodome-scheme", Langs: []string{"python"}, Re: re(`\b(PKCS1_OAEP|PKCS1_v1_5|pkcs1_15|pss|DSS)\.new\(`),
		Resolve: func(m string) (algo, bool) {
			return map[string]algo{"PKCS1_OAEP": algRSAEnc, "PKCS1_v1_5": algRSA, "pkcs1_15": algRSASig, "pss": algRSASig, "DSS": algECDSA}[m], true
		}},
	{ID: "py-cryptography-mlkem", Langs: []string{"python"}, Re: re(`\bmlkem\.MLKEM(512|768|1024)(?:Private|Public)Key\.\w+\(`), Alg: algMLKEM, Detail: mlkemParams},
	{ID: "py-paramiko-key", Langs: []string{"python"}, Re: re(`\b(RSAKey|ECDSAKey|DSSKey|Ed25519Key)\b`),
		Resolve: func(m string) (algo, bool) {
			return map[string]algo{"RSAKey": algRSASig, "ECDSAKey": algECDSA, "DSSKey": algDSA, "Ed25519Key": algEd25519}[m], true
		}},
	{ID: "py-import", Langs: []string{"python"}, IsImport: true, Re: re(`from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+([\w, ]+)`),
		Resolve: byName},
	{ID: "py-import-pycryptodome", Langs: []string{"python"}, IsImport: true, Re: re(`from\s+Cryptodome?\.PublicKey\s+import\s+(RSA|ECC|DSA)`),
		Resolve: func(m string) (algo, bool) {
			return map[string]algo{"RSA": algRSA, "ECC": algEC, "DSA": algDSA}[m], true
		}},

	// --- Java / Kotlin (JCA)
	{ID: "java-jca-getinstance", Langs: []string{"java", "kotlin"}, Re: re(`\b(?:KeyPairGenerator|KeyFactory|KeyAgreement|Signature|Cipher|KEM)\.getInstance\(\s*"([^"]+)"`), Resolve: byName},
	{ID: "java-ec-spec", Langs: []string{"java", "kotlin"}, Re: re(`new\s+ECGenParameterSpec\(\s*"([^"]+)"`), Alg: algEC, Detail: func(m []string) string { return m[1] }},
	{ID: "java-rsa-spec", Langs: []string{"java", "kotlin"}, Re: re(`new\s+RSAKeyGenParameterSpec\(`), Alg: algRSA},

	// --- JavaScript / TypeScript (Node crypto, WebCrypto, node-forge)
	{ID: "js-generatekeypair", Langs: []string{"javascript", "typescript"}, Re: re(`\bgenerateKeyPair(?:Sync)?\(\s*['"]([\w-]+)['"]`), Resolve: byName},
	{ID: "js-ecdh-dh", Langs: []string{"javascript", "typescript"}, Re: re(`\bcreate(ECDH|DiffieHellman|DiffieHellmanGroup)\(`), Resolve: byName},
	{ID: "js-rsa-encrypt", Langs: []string{"javascript", "typescript"}, Re: re(`\b(?:publicEncrypt|privateDecrypt)\(`), Alg: algRSAEnc},
	{ID: "js-webcrypto", Langs: []string{"javascript", "typescript"}, Re: re(`name\s*:\s*['"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['"]`), Resolve: byName},
	{ID: "js-forge-rsa", Langs: []string{"javascript", "typescript"}, Re: re(`\bpki\.rsa\.generateKeyPair\(`), Alg: algRSA},

	// --- C / C++ (OpenSSL)
	{ID: "c-openssl-rsa", Langs: []string{"c", "cpp"}, Re: re(`\b(RSA_generate_key(?:_ex)?|RSA_sign|RSA_verify|RSA_public_encrypt|RSA_private_decrypt)\s*\(`), Alg: algRSA},
	{ID: "c-openssl-ec", Langs: []string{"c", "cpp"}, Re: re(`\b(EC_KEY_new_by_curve_name|EC_KEY_generate_key)\s*\(`), Alg: algEC},
	{ID: "c-openssl-ecdsa", Langs: []string{"c", "cpp"}, Re: re(`\bECDSA_(?:do_)?(?:sign|verify)\s*\(`), Alg: algECDSA},
	{ID: "c-openssl-ecdh", Langs: []string{"c", "cpp"}, Re: re(`\bECDH_compute_key\s*\(`), Alg: algECDH},
	{ID: "c-openssl-dh", Langs: []string{"c", "cpp"}, Re: re(`\b(DH_new|DH_generate_key|DH_compute_key)\s*\(`), Alg: algDH},
	{ID: "c-openssl-dsa", Langs: []string{"c", "cpp"}, Re: re(`\b(DSA_generate_parameters(?:_ex)?|DSA_sign|DSA_verify)\s*\(`), Alg: algDSA},
	{ID: "c-openssl-evp", Langs: []string{"c", "cpp"}, Re: re(`\bEVP_PKEY_CTX_new_(?:id|from_name)\s*\(\s*(?:NULL\s*,\s*)?"?(?:EVP_PKEY_)?(RSA|EC|DH|DSA|ED25519|X25519|ED448|X448|ML-KEM-\d+|ML-DSA-\d+)\b`), Resolve: byName},

	// --- Any language: JWT/JOSE signing algorithms (RFC 7518)
	{ID: "jose-alg", Re: re(`["'\x60]((?:RS|PS|ES)(?:256|384|512))["'\x60]`), Resolve: jwtAlg},
}
