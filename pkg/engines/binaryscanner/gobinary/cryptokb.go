// Package gobinary inspects compiled Go binaries for cryptographic usage. It
// reads the embedded build information for third-party module dependencies
// and the function table (pclntab) for the crypto packages actually linked
// in, including the standard library, and cross-references both against a
// curated knowledge base of cryptographic Go packages.
package gobinary

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

//go:embed cryptokb.json
var cryptoKBData []byte

// PrimitiveMixed marks a multi-purpose module that bundles unrelated
// primitives (golang.org/x/crypto, CIRCL, Tink). Such a module is reported as
// a dependency only: which of its algorithms a binary uses is decided by the
// packages found in its function table.
const PrimitiveMixed = "mixed"

// KBEntry describes a single cryptographic module or package in the
// knowledge base.
type KBEntry struct {
	// Module is the fully-qualified Go module or package import path.
	Module string `json:"module"`
	// Algorithms lists the cryptographic algorithms provided by this module.
	Algorithms []string `json:"algorithms"`
	// Variants lists parameter-set suffixes ("768", "1024"). When set, the
	// reported algorithm is Algorithms[0] + "-" + variant for each variant
	// that appears in a linked function or package name, so crypto/mlkem
	// yields ML-KEM-768 or ML-KEM-1024 depending on what the binary uses.
	Variants []string `json:"variants,omitempty"`
	// Primitive is the broad cryptographic primitive category
	// (e.g., "symmetric", "pke", "hash", "signature", "kdf", "mac", "kem",
	// "rng", "protocol"), or PrimitiveMixed for multi-purpose modules.
	Primitive string `json:"primitive"`
	// PQCSafe indicates whether the module provides only post-quantum-safe
	// algorithms.
	PQCSafe bool `json:"pqcSafe"`
	// Symbols is true when functions of this package in a binary's function
	// table are reported as use of its algorithms. It is left false for
	// packages every TLS-capable binary links (hashes, AES, x509), which
	// would only add noise.
	Symbols bool `json:"symbols,omitempty"`
	// Notes is a human-readable description of the module's cryptographic role.
	Notes string `json:"notes"`
}

var (
	kbOnce    sync.Once
	kbEntries []KBEntry
	// kbIndex maps module import path to the corresponding KBEntry pointer.
	kbIndex map[string]*KBEntry
)

// loadCryptoKB initialises the knowledge base exactly once. It unmarshals the
// embedded JSON and builds a fast lookup index keyed on module path. Errors
// during unmarshal are silently ignored — an empty KB is still functional and
// prevents a hard startup failure for embedded data that cannot be changed at
// runtime.
func loadCryptoKB() {
	kbOnce.Do(func() {
		if err := json.Unmarshal(cryptoKBData, &kbEntries); err != nil {
			// Unreachable in production: embedded data is generated at compile time.
			kbEntries = nil
		}
		kbIndex = make(map[string]*KBEntry, len(kbEntries))
		for i := range kbEntries {
			kbIndex[kbEntries[i].Module] = &kbEntries[i]
		}
	})
}

// LookupModule returns the KBEntry for the given module import path, or nil if
// the path is not in the knowledge base. The first call triggers a one-time
// load of the embedded JSON data.
func LookupModule(module string) *KBEntry {
	loadCryptoKB()
	return kbIndex[module]
}

// LookupPrefix returns the KBEntry whose path is the longest prefix of the
// import path at a path-segment boundary, or nil when none matches. So
// "golang.org/x/crypto/ssh/agent" resolves to the golang.org/x/crypto/ssh
// entry rather than to golang.org/x/crypto, and "github.com/cloudflare/circlx"
// does not resolve to CIRCL.
func LookupPrefix(importPath string) *KBEntry {
	loadCryptoKB()
	for p := importPath; p != ""; {
		if e, ok := kbIndex[p]; ok {
			return e
		}
		i := strings.LastIndexByte(p, '/')
		if i < 0 {
			break
		}
		p = p[:i]
	}
	return nil
}

// Entries returns a copy of all knowledge-base entries. Useful for enumeration
// in tests and diagnostics. The first call triggers a one-time load.
func Entries() []KBEntry {
	loadCryptoKB()
	out := make([]KBEntry, len(kbEntries))
	copy(out, kbEntries)
	return out
}
