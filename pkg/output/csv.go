package output

import (
	"encoding/csv"
	"io"
	"strconv"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// WriteCSV writes findings as RFC 4180 CSV to w.
// The header row is always emitted, even when Findings is empty.
// encoding/csv handles all quoting (commas, quotes, newlines in fields).
func WriteCSV(w io.Writer, result ScanResult) error {
	cw := csv.NewWriter(w)
	cw.UseCRLF = true // RFC 4180 §2 requires CRLF line endings

	header := []string{
		"severity", "confidence", "algorithm", "primitive", "keySize", "risk",
		"pqcPresent", "pqcMaturity", "negotiatedGroupName", "handshakeVolumeClass",
		"handshakeBytes", "file", "line", "sourceEngine", "reachable",
		"partialInventory", "partialInventoryReason", "dedupeKey",
		// Migration-planning columns. Appended at the end so existing
		// column positions stay stable for downstream spreadsheets.
		"library", "version", "mode", "curve", "hndlRisk", "migrationEffort",
		"recommendation", "targetAlgorithm", "targetStandard", "corroboratedBy",
		"relativeFile",
		// Crypto-agility columns (appended; earlier positions unchanged).
		"algorithmSource", "pqcReady", "pqcMinVersion",
		// Identity columns shared with the JSON, SARIF and GitLab reports.
		"ruleId", "fingerprint", "baselineState",
	}
	if err := cw.Write(header); err != nil {
		return err
	}

	for _, e := range result.Entries() {
		rec := findingToCSVRecord(e.Finding, result.Target)
		rec = append(rec, neutralizeFormula(e.RuleID), e.Fingerprint, e.BaselineState)
		if err := cw.Write(rec); err != nil {
			return err
		}
	}

	cw.Flush()
	return cw.Error()
}

func findingToCSVRecord(f findings.UnifiedFinding, target string) []string {
	algName := ""
	primitive := ""
	keySize := ""
	mode := ""
	curve := ""
	if f.Algorithm != nil {
		algName = f.Algorithm.Name
		primitive = f.Algorithm.Primitive
		mode = f.Algorithm.Mode
		curve = f.Algorithm.Curve
		if f.Algorithm.KeySize > 0 {
			keySize = strconv.Itoa(f.Algorithm.KeySize)
		}
	}
	library, version, pqcReady, pqcMinVersion := "", "", "", ""
	if f.Dependency != nil {
		library = f.Dependency.Library
		version = f.Dependency.Version
		pqcReady = f.Dependency.PQCReady
		pqcMinVersion = f.Dependency.PQCMinVersion
	}
	relFile := f.Location.File
	if endpoint, frag, ok := splitSyntheticPath(relFile); ok {
		relFile = endpoint
		if frag != "" {
			relFile += "#" + frag
		}
	} else if target != "" {
		relFile = relativePath(relFile, target)
	}

	handshakeBytes := ""
	if f.HandshakeBytes > 0 {
		handshakeBytes = strconv.FormatInt(f.HandshakeBytes, 10)
	}

	nf := neutralizeFormula
	return []string{
		nf(string(f.Severity)),
		nf(string(f.Confidence)),
		nf(algName),
		nf(primitive),
		keySize,
		nf(string(f.QuantumRisk)),
		strconv.FormatBool(f.PQCPresent),
		nf(f.PQCMaturity),
		nf(f.NegotiatedGroupName),
		nf(f.HandshakeVolumeClass),
		handshakeBytes,
		nf(f.Location.File),
		strconv.Itoa(f.Location.Line),
		nf(f.SourceEngine),
		nf(string(f.Reachable)),
		strconv.FormatBool(f.PartialInventory),
		nf(f.PartialInventoryReason),
		nf(relativeDedupeKey(f, target)),
		nf(library),
		nf(version),
		nf(mode),
		nf(curve),
		nf(f.HNDLRisk),
		nf(f.MigrationEffort),
		nf(f.Recommendation),
		nf(f.TargetAlgorithm),
		nf(f.TargetStandard),
		nf(strings.Join(f.CorroboratedBy, ";")),
		nf(relFile),
		nf(f.AlgorithmSource),
		nf(pqcReady),
		nf(pqcMinVersion),
	}
}

// neutralizeFormula prepends a single quote to fields whose first character
// could trigger formula execution in spreadsheet applications (Excel DDE,
// Google Sheets WEBSERVICE, etc.). The OWASP CSV injection defence.
func neutralizeFormula(s string) string {
	if len(s) == 0 {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// relativeDedupeKey is the finding's dedupe key with the file part relative
// to the scan target, so the key is the same on every checkout. Package
// (PURL) keys and network endpoints carry no file path and are unchanged.
func relativeDedupeKey(f findings.UnifiedFinding, target string) string {
	if _, _, synthetic := splitSyntheticPath(f.Location.File); !synthetic && target != "" {
		f.Location.File = targetRelativePath(f.Location.File, target)
	}
	return f.DedupeKey()
}
