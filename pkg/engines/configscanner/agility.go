package configscanner

// Crypto-agility notes for algorithm-list directives.
//
// matchCryptoParams reports every algorithm a list directive enables, one
// finding per atom. That answers "which algorithms are configured" but loses
// the property of the list as a whole that matters for migration: does this
// key-exchange list offer a hybrid post-quantum group at all, and does this
// protocol setting allow TLS 1.3 (the only TLS version that can carry
// ML-KEM)? agilityNotes adds one list-level finding per directive that
// fails either check. The notes carry no Algorithm — the assets are already
// reported — and are identified by their findings.AgilityNote* RawIdentifier
// prefix.

import (
	"strings"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

// maxProtocolPatterns / minProtocolPatterns are the protocol list keys that
// set an upper / lower bound instead of enumerating versions.
var (
	maxProtocolPatterns = map[string]bool{
		"tls_maximum_protocol_version": true, "maxprotocolversion": true, "maxprotocol": true,
	}
	minProtocolPatterns = map[string]bool{
		"tls_minimum_protocol_version": true, "minprotocolversion": true, "minprotocol": true,
	}
)

// listDirective describes a matched algorithm-list key for the agility
// checks: what it lists and how to name it in a message.
type listDirective struct {
	name      string // "ssl_ecdh_curve", "ssl_conf_command Groups"
	value     string // the list itself (command word removed)
	groups    bool   // TLS key-exchange groups
	sshKex    bool   // SSH KexAlgorithms
	protocols bool   // protocol versions
	maxBound  bool   // protocols: an upper bound
	minBound  bool   // protocols: a lower bound (never pins)
}

// resolveListDirective classifies kv as a list directive. ok is false for
// keys that are not algorithm lists or carry neither groups nor protocols.
func resolveListDirective(kv KeyValue) (listDirective, bool) {
	probe := newKeyProbe(kv.Key)
	if !probe.mayMatchAny() || probe.matches(preferServerCiphersKey) {
		return listDirective{}, false
	}
	pattern := ""
	for _, p := range listValueKeyPatterns {
		if probe.namesSetting(p) {
			pattern = p
			break
		}
	}
	if pattern == "" {
		return listDirective{}, false
	}
	d := listDirective{name: kv.Key, value: kv.Value}
	kind := listKeyKinds[pattern]
	switch {
	case kind == listConfCmd:
		// "Groups X25519:secp256r1" / "MaxProtocol TLSv1.2".
		trimmed := strings.TrimLeft(kv.Value, " \t\"'")
		i := strings.IndexAny(trimmed, " \t")
		if i <= 0 {
			return listDirective{}, false
		}
		cmd := strings.ToLower(trimmed[:i])
		d.name = kv.Key + " " + trimmed[:i]
		d.value = strings.TrimSpace(trimmed[i+1:])
		switch confCmdKinds[cmd] {
		case listGroups:
			d.groups = true
		case listProtocols:
			d.protocols = true
			d.maxBound = cmd == "maxprotocol"
			d.minBound = cmd == "minprotocol"
		default:
			return listDirective{}, false
		}
	case kind == listGroups:
		d.groups = true
	case kind == listProtocols, pattern == "sslprotocol":
		d.protocols = true
		d.maxBound = maxProtocolPatterns[pattern]
		d.minBound = minProtocolPatterns[pattern]
	case pattern == "kexalgorithms":
		d.sshKex = true
	default:
		return listDirective{}, false
	}
	return d, true
}

// isPostQuantumKexAtom reports whether a key-exchange atom is a hybrid or
// pure post-quantum KEM (X25519MLKEM768, mlkem768x25519-sha256,
// sntrup761x25519-sha512, MLKEM768, ...).
func isPostQuantumKexAtom(a cryptoAtom) bool {
	if a.Primitive == "kem" {
		return true
	}
	n := strings.ToLower(a.Name)
	for _, s := range []string{"mlkem", "ml-kem", "kyber", "sntrup", "frodo", "x-wing", "xwing"} {
		if strings.Contains(n, s) {
			return true
		}
	}
	return false
}

// agilityNotes returns the list-level agility findings for a config file.
func agilityNotes(filePath string, kvPairs []KeyValue) []findings.UnifiedFinding {
	var out []findings.UnifiedFinding
	for _, kv := range mergeArrayElements(kvPairs) {
		d, ok := resolveListDirective(kv)
		if !ok {
			continue
		}
		atoms := decomposeListValue(d.value)
		switch {
		case d.groups || d.sshKex:
			// sshd "+x", "-x" and "^x" edit the built-in default list
			// instead of replacing it; what the result offers depends on
			// the OpenSSH version, not on this line.
			if lead := strings.TrimLeft(d.value, " \t\"'"); d.sshKex && lead != "" && strings.ContainsRune("+-^", rune(lead[0])) {
				continue
			}
			classical, postQuantum := 0, 0
			for _, a := range atoms {
				switch {
				case isPostQuantumKexAtom(a):
					postQuantum++
				case a.Primitive == "key-exchange":
					classical++
				}
			}
			if classical == 0 || postQuantum > 0 {
				continue
			}
			group, where := "X25519MLKEM768", "needs TLS 1.3 and a PQC-capable TLS library, e.g. OpenSSL >= 3.5"
			if d.sshKex {
				group, where = "mlkem768x25519-sha256", "OpenSSH >= 9.9; sntrup761x25519-sha512 on 9.0-9.8"
			}
			out = append(out, newAgilityNote(filePath, kv,
				findings.AgilityNoteNoHybridKex+d.name+"="+d.value,
				"This key-exchange list offers classical groups only, so no session can negotiate a post-quantum key exchange. "+
					"Add the hybrid "+group+" as the first entry ("+where+") and keep the classical entries as fallback for older peers."))
		case d.protocols && !d.minBound:
			var has13, hasOlder bool
			for _, a := range atoms {
				if a.Primitive != "protocol" {
					continue
				}
				if a.Name == "TLSv1.3" {
					has13 = true
				} else {
					hasOlder = true
				}
			}
			if has13 || !hasOlder {
				continue
			}
			what := "does not enable TLS 1.3"
			if d.maxBound {
				what = "caps the protocol below TLS 1.3"
			}
			out = append(out, newAgilityNote(filePath, kv,
				findings.AgilityNoteTLSPinned+d.name+"="+d.value,
				"This setting "+what+". Hybrid ML-KEM key exchange (X25519MLKEM768) is defined for TLS 1.3 only, "+
					"so no library upgrade or group setting can make these connections quantum-safe until TLS 1.3 is enabled here."))
		}
	}
	return out
}

func newAgilityNote(filePath string, kv KeyValue, rawID, recommendation string) findings.UnifiedFinding {
	return findings.UnifiedFinding{
		Location:        findings.Location{File: filePath, Line: kv.Line},
		Confidence:      findings.ConfidenceMedium,
		SourceEngine:    "config-scanner",
		Reachable:       findings.ReachableUnknown,
		RawIdentifier:   rawID,
		Severity:        findings.SevLow,
		Recommendation:  recommendation,
		AlgorithmSource: findings.AlgSourceConfig,
	}
}

// mergeArrayElements folds consecutive array elements of one key
// ("ecdh_curves[0]=X25519MLKEM768", "ecdh_curves[1]=P-256", as the YAML /
// JSON / TOML parsers flatten lists) into a single pair holding the whole
// list, located at the first element. Pairs that are not array elements are
// passed through unchanged.
func mergeArrayElements(kvPairs []KeyValue) []KeyValue {
	out := make([]KeyValue, 0, len(kvPairs))
	lastBase := ""
	for _, kv := range kvPairs {
		base, isElem := arrayElementBase(kv.Key)
		if !isElem {
			out = append(out, kv)
			lastBase = ""
			continue
		}
		if base == lastBase && len(out) > 0 {
			out[len(out)-1].Value += ":" + kv.Value
			continue
		}
		merged := kv
		merged.Key = base
		out = append(out, merged)
		lastBase = base
	}
	return out
}

// arrayElementBase strips a trailing "[N]" index from a flattened key.
func arrayElementBase(key string) (string, bool) {
	if !strings.HasSuffix(key, "]") {
		return key, false
	}
	i := strings.LastIndexByte(key, '[')
	if i <= 0 || i+1 >= len(key)-1 {
		return key, false
	}
	for _, c := range key[i+1 : len(key)-1] {
		if c < '0' || c > '9' {
			return key, false
		}
	}
	return key[:i], true
}
