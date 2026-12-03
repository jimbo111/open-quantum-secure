package cryptoscan

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// rawResults is the top-level JSON envelope from cryptoscan.
type rawResults struct {
	Findings []rawFinding `json:"findings"`
}

// rawFinding mirrors a single finding from cryptoscan's JSON output
// (cryptoscan 1.x). Fields this adapter does not use are omitted.
type rawFinding struct {
	ID          string `json:"id"`          // pattern ID + line + column, e.g. "RSA-001-12-9"
	FindingType string `json:"findingType"` // "algorithm", "config", "protocol", "secret"
	Category    string `json:"category"`
	Algorithm   string `json:"algorithm"` // family name: "RSA", "ECC", "ML-KEM", "SHA-2", "AES-GCM", ...
	Primitive   string `json:"primitive"` // "hash", "pke", "signature", "aead", "kem", "kdf", "mac", "xof", ...
	KeySize     int    `json:"keySize"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Column      int    `json:"column"`
	Match       string `json:"match"`       // the matched source text, e.g. "ecdsa", "aes-256-gcm", "ML-KEM-768"
	Context     string `json:"context"`     // the source line the match is on
	Severity    int    `json:"severity"`    // 0=INFO, 1=LOW, 2=MEDIUM, 3=HIGH, 4=CRITICAL
	QuantumRisk string `json:"quantumRisk"` // VULNERABLE, PARTIAL, SAFE, UNKNOWN
	Confidence  string `json:"confidence"`  // HIGH, MEDIUM, LOW
}

// Engine is the cryptoscan engine wrapper.
type Engine struct {
	binaryPath string
}

// New creates a cryptoscan engine, searching for the binary in known locations.
func New(engineDirs ...string) *Engine {
	e := &Engine{}
	e.binaryPath = e.findBinary(engineDirs)
	return e
}

func (e *Engine) Name() string       { return "cryptoscan" }
func (e *Engine) Tier() engines.Tier { return engines.Tier1Pattern }
func (e *Engine) Available() bool    { return e.binaryPath != "" }
func (e *Engine) Version() string    { return engines.ProbeVersion(e.binaryPath) }
func (e *Engine) SupportedLanguages() []string {
	return []string{"c", "cpp", "java", "python", "go", "swift", "php", "rust",
		"javascript", "typescript", "ruby", "csharp", "kotlin", "scala"}
}

// scanArgs builds the cryptoscan 1.x command line.
//
//   - --include-quantum-safe: by default cryptoscan withholds AES and the
//     SHA-2 family ("need no migration"). An inventory needs them, and the
//     AES key size decides whether a use is quantum-weakened.
//   - --no-config: a .cryptoscan.yaml in the scanned tree can switch
//     patterns and whole categories off. What a scan reports is decided by
//     oqs-scanner's own configuration, not by a file the scanned repository
//     supplies to a third-party tool.
//   - "--" keeps a target that begins with "-" from being read as a flag.
func scanArgs(target string) []string {
	return []string{"scan", "--format", "json", "--include-quantum-safe", "--no-config", "--no-color", "--", target}
}

// Scan runs the cryptoscan binary and normalizes its JSON output.
func (e *Engine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	if !e.Available() {
		return nil, fmt.Errorf("cryptoscan binary not found")
	}

	out, stderrMsg, err := engines.RunSubprocess(ctx, e.binaryPath, scanArgs(opts.TargetPath)...)
	if err != nil {
		// cryptoscan exits 1 whenever it reports a finding; still parse the output.
		if len(out) == 0 {
			if stderrMsg != "" {
				return nil, fmt.Errorf("cryptoscan failed: %w: %s", err, stderrMsg)
			}
			return nil, fmt.Errorf("cryptoscan failed: %w", err)
		}
	}

	var raw rawResults
	if err := json.Unmarshal(out, &raw); err != nil {
		return nil, fmt.Errorf("cryptoscan JSON parse: %w", err)
	}

	result := make([]findings.UnifiedFinding, 0, len(raw.Findings))
	for _, f := range raw.Findings {
		uf := normalize(f)
		// Findings that name no algorithm (certificate and key-file markers,
		// library imports, bare "key_size=2048" settings, secrets) carry
		// nothing the classifier can act on. They used to be emitted as
		// findings with neither an algorithm nor a dependency.
		if uf.Algorithm == nil {
			continue
		}
		result = append(result, uf)
	}

	return result, nil
}

// normalize converts a cryptoscan finding into a UnifiedFinding. Algorithm is
// nil when the finding names none or is not an algorithm, config or protocol
// finding; Scan drops those.
func normalize(raw rawFinding) findings.UnifiedFinding {
	uf := findings.UnifiedFinding{
		Location: findings.Location{
			File:   raw.File,
			Line:   raw.Line,
			Column: raw.Column,
		},
		Confidence:    mapConfidence(raw.Confidence),
		SourceEngine:  "cryptoscan",
		Reachable:     findings.ReachableUnknown,
		RawIdentifier: raw.Algorithm,
	}

	switch raw.FindingType {
	case "algorithm", "config", "protocol":
		if raw.Algorithm != "" {
			alg := refine(raw)
			uf.Algorithm = &alg
		}
	}

	return uf
}

// mapConfidence normalizes cryptoscan confidence to our enum.
func mapConfidence(cs string) findings.Confidence {
	switch strings.ToUpper(cs) {
	case "HIGH":
		return findings.ConfidenceHigh
	case "LOW":
		return findings.ConfidenceLow
	default:
		return findings.ConfidenceMedium
	}
}

// mapPrimitive normalizes cryptoscan primitive names to our convention.
// The comparison is case-insensitive so upstream engines emitting "PKE" or
// "AEAD" still get mapped correctly.
func mapPrimitive(p string) string {
	switch strings.ToLower(p) {
	case "pke":
		return "asymmetric"
	case "kem":
		return "kem"
	case "aead":
		return "symmetric"
	case "block-cipher":
		return "symmetric"
	case "stream-cipher":
		return "symmetric"
	case "xof":
		return "hash"
	case "key-exchange":
		return "key-exchange"
	default:
		// hash, signature, kdf, mac — normalise casing so downstream
		// consumers (policy, compliance) don't see a mix of "HASH" / "hash".
		return strings.ToLower(p)
	}
}

func (e *Engine) findBinary(extraDirs []string) string {
	return engines.FindBinary(extraDirs, "cryptoscan")
}

func isExecutable(path string) bool {
	return engines.IsExecutable(path)
}
