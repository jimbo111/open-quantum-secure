package keyfile

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// Key material embedded in YAML / JSON documents: Kubernetes Secrets
// (base64 "tls.crt" / "tls.key" under data:, PEM block scalars under
// stringData:), Helm values, cloud service-account JSON files and the like.
// The documents are not parsed; PEM is located textually so that malformed
// or templated files are still covered.

var (
	pemBeginMarker = []byte("-----BEGIN ")
	pemEndMarker   = []byte("-----END ")
	pemDashes      = []byte("-----")
	// base64PEMPrefix is base64("-----BEGIN"): every base64-encoded PEM
	// document starts with it.
	base64PEMPrefix = []byte("LS0tLS1CRUdJTi")
)

// maxEmbeddedBlocks caps the PEM blocks / base64 values read from one file.
const maxEmbeddedBlocks = 1000

// hasEmbeddedKeyMaterial is the cheap pre-check for YAML/JSON files.
func hasEmbeddedKeyMaterial(data []byte) bool {
	return bytes.Contains(data, pemBeginMarker) || bytes.Contains(data, base64PEMPrefix)
}

// scanEmbedded finds PEM blocks inside a YAML/JSON document, both inline
// (indented block scalars, strings with "\n" escapes) and base64-encoded
// (Kubernetes Secret data). Findings carry the line of the BEGIN marker or
// of the base64 value.
func scanEmbedded(path string, data []byte) []findings.UnifiedFinding {
	var out []findings.UnifiedFinding

	// Inline PEM.
	pos := 0
	for n := 0; n < maxEmbeddedBlocks; n++ {
		i := bytes.Index(data[pos:], pemBeginMarker)
		if i < 0 {
			break
		}
		start := pos + i
		end := embeddedPEMEnd(data, start)
		if end < 0 {
			pos = start + len(pemBeginMarker)
			continue
		}
		if block, _ := pem.Decode(normalizeEmbeddedPEM(data[start:end])); block != nil {
			out = append(out, findingsForPEMBlock(path, lineAt(data, start), block)...)
		}
		pos = end
	}

	// Base64-encoded PEM.
	pos = 0
	for n := 0; n < maxEmbeddedBlocks; n++ {
		i := bytes.Index(data[pos:], base64PEMPrefix)
		if i < 0 {
			break
		}
		start := pos + i
		end := start
		for end < len(data) && isBase64Byte(data[end]) {
			end++
		}
		pos = end
		if start > 0 && isBase64Byte(data[start-1]) {
			continue // inside a longer token, not the start of a value
		}
		decoded, ok := decodeBase64(data[start:end])
		if !ok || !bytes.Contains(decoded, pemBeginMarker) {
			continue
		}
		line := lineAt(data, start)
		for _, f := range scanPEM(path, decoded) {
			f.Location.Line = line
			out = append(out, f)
		}
	}
	return out
}

// embeddedPEMEnd returns the offset just past the "-----END X-----" marker
// of the block starting at start, or -1.
func embeddedPEMEnd(data []byte, start int) int {
	i := bytes.Index(data[start:], pemEndMarker)
	if i < 0 {
		return -1
	}
	labelStart := start + i + len(pemEndMarker)
	j := bytes.Index(data[labelStart:], pemDashes)
	if j < 0 || j > 64 {
		return -1
	}
	return labelStart + j + len(pemDashes)
}

// normalizeEmbeddedPEM turns an embedded block back into plain PEM: literal
// "\n" / "\r" escapes become line breaks and each line loses the
// indentation of its YAML block scalar.
func normalizeEmbeddedPEM(block []byte) []byte {
	block = bytes.ReplaceAll(block, []byte(`\r`), nil)
	block = bytes.ReplaceAll(block, []byte(`\n`), []byte("\n"))
	lines := bytes.Split(block, []byte("\n"))
	var b bytes.Buffer
	b.Grow(len(block) + 1)
	for _, l := range lines {
		b.Write(bytes.TrimSpace(l))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

func lineAt(data []byte, offset int) int {
	return 1 + bytes.Count(data[:offset], []byte("\n"))
}

func isBase64Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '='
}

func decodeBase64(tok []byte) ([]byte, bool) {
	s := string(bytes.TrimRight(tok, "="))
	out, err := base64.RawStdEncoding.DecodeString(s)
	return out, err == nil
}
