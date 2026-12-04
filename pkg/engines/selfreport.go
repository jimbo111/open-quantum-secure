package engines

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// selfreport.go keeps the scanner from reporting on its own output. A
// report written into the scanned tree (the usual CI layout: results next
// to the code) lists algorithm names such as "RSA-2048" and "MD5", which
// the config scanner would otherwise read back as cryptographic settings on
// the next scan.

// ownReportHeadBytes is how much of a file IsOwnReport inspects. Every
// report format puts its identifying fields at the very top.
const ownReportHeadBytes = 8192

// ownReportExts are the extensions the report writers produce.
var ownReportExts = map[string]bool{
	".json": true, ".sarif": true, ".xml": true, ".csv": true, ".html": true, ".htm": true,
}

// IsOwnReport reports whether the file at path is a report written by this
// scanner (JSON, SARIF, CycloneDX CBOM, GitLab SAST / Code Quality, JUnit,
// CSV or HTML). Only the head of the file is read.
func IsOwnReport(path string) bool {
	if !ownReportExts[strings.ToLower(filepath.Ext(path))] {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, ownReportHeadBytes)
	n, _ := io.ReadFull(f, head)
	return IsOwnReportHead(head[:n])
}

// IsOwnReportHead is IsOwnReport on the leading bytes of a file.
func IsOwnReportHead(head []byte) bool {
	// Compare without whitespace so indented and compact JSON look alike.
	compact := bytes.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\r':
			return -1
		}
		return r
	}, head)
	has := func(s string) bool { return bytes.Contains(compact, []byte(s)) }
	switch {
	case len(compact) == 0:
		return false
	case compact[0] == '{' || compact[0] == '[':
		switch {
		// JSON report (schemaVersion 2 and later).
		case has(`"schemaVersion":`) && has(`"tool":"oqs-scanner"`):
			return true
		// JSON report from releases before schemaVersion.
		case has(`"target":`) && has(`"engines":`) && has(`"summary":{"totalFindings":`):
			return true
		// SARIF.
		case has(`sarif`) && has(`"driver":{"name":"oqs-scanner"`):
			return true
		// CycloneDX CBOM, bare or in the signed envelope.
		case has(`"bomFormat":"CycloneDX"`) && has(`"name":"oqs-scanner"`):
			return true
		// GitLab SAST report.
		case has(`"analyzer":{"id":"oqs-scanner"`):
			return true
		// GitLab Code Quality report.
		case has(`"engine_name":"oqs-scanner"`):
			return true
		}
		return false
	case has(`<testsuitesname="oqs-scanner"`):
		return true
	case has(`<title>OQSScannerReport`):
		return true
	case bytes.HasPrefix(compact, []byte("severity,confidence,algorithm,primitive,keySize,risk,")):
		return true
	}
	return false
}

// FilterOwnReports drops findings located in the scanner's own output: the
// files in skipFiles (the paths this run writes its reports to) and any
// file IsOwnReport recognises. Each file is inspected once.
func FilterOwnReports(ff []findings.UnifiedFinding, skipFiles []string) []findings.UnifiedFinding {
	if len(ff) == 0 {
		return ff
	}
	skip := make(map[string]bool, len(skipFiles)*2)
	for _, p := range skipFiles {
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		skip[p] = true
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			skip[resolved] = true
		}
	}
	verdict := map[string]bool{}
	isOwn := func(file string) bool {
		if v, ok := verdict[file]; ok {
			return v
		}
		v := skip[file]
		if !v && filepath.IsAbs(file) {
			if resolved, err := filepath.EvalSymlinks(file); err == nil && skip[resolved] {
				v = true
			}
		}
		if !v {
			v = IsOwnReport(file)
		}
		verdict[file] = v
		return v
	}
	kept := ff[:0:0]
	for _, f := range ff {
		file := f.Location.File
		if file == "" || strings.HasPrefix(file, "(") || !isOwn(file) {
			kept = append(kept, f)
		}
	}
	return kept
}
