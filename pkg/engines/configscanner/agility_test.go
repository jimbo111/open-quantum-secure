package configscanner

import (
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/findings"
)

func TestAgilityNotes(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
		want  string // RawIdentifier prefix, "" = no note
	}{
		{"nginx classical curves", "ssl_ecdh_curve", "X25519:prime256v1", findings.AgilityNoteNoHybridKex},
		{"nginx hybrid first", "ssl_ecdh_curve", "X25519MLKEM768:X25519", ""},
		{"nginx conf command groups", "ssl_conf_command", "Groups X25519:secp384r1", findings.AgilityNoteNoHybridKex},
		{"nginx conf command hybrid", "ssl_conf_command", "Groups X25519MLKEM768:X25519", ""},
		{"apache conf cmd curves", "SSLOpenSSLConfCmd", "Curves secp384r1", findings.AgilityNoteNoHybridKex},
		{"openssl.cnf groups", "Groups", "x25519:secp256r1", findings.AgilityNoteNoHybridKex},
		{"openssl.cnf pure mlkem", "Groups", "MLKEM768", ""},
		{"sshd classical", "KexAlgorithms", "curve25519-sha256,diffie-hellman-group14-sha256", findings.AgilityNoteNoHybridKex},
		{"sshd mlkem", "KexAlgorithms", "mlkem768x25519-sha256,curve25519-sha256", ""},
		{"sshd sntrup", "KexAlgorithms", "sntrup761x25519-sha512@openssh.com,curve25519-sha256", ""},
		{"sshd append to defaults", "KexAlgorithms", "+diffie-hellman-group14-sha256", ""},
		{"sshd remove from defaults", "KexAlgorithms", "-diffie-hellman-group1-sha1", ""},
		{"ciphers are not kex", "ssl_ciphers", "ECDHE-RSA-AES128-GCM-SHA256", ""},
		{"unrelated groups key", "ldap.groups", "admins, staff", ""},
		{"nginx tls1.2 only", "ssl_protocols", "TLSv1.2", findings.AgilityNoteTLSPinned},
		{"nginx old and 1.2", "ssl_protocols", "TLSv1.1 TLSv1.2", findings.AgilityNoteTLSPinned},
		{"nginx with 1.3", "ssl_protocols", "TLSv1.2 TLSv1.3", ""},
		{"apache explicit 1.2", "SSLProtocol", "-all +TLSv1.2", findings.AgilityNoteTLSPinned},
		{"apache all minus old", "SSLProtocol", "all -SSLv3 -TLSv1 -TLSv1.1", ""},
		{"max protocol 1.2", "MaxProtocol", "TLSv1.2", findings.AgilityNoteTLSPinned},
		{"max protocol 1.3", "MaxProtocol", "TLSv1.3", ""},
		{"min protocol 1.2 never pins", "MinProtocol", "TLSv1.2", ""},
		{"envoy max", "tls_maximum_protocol_version", "TLSv1_2", findings.AgilityNoteTLSPinned},
		{"envoy min", "tls_minimum_protocol_version", "TLSv1_2", ""},
		{"conf command max", "ssl_conf_command", "MaxProtocol TLSv1.2", findings.AgilityNoteTLSPinned},
		{"conf command min", "ssl_conf_command", "MinProtocol TLSv1.2", ""},
		{"prefer server ciphers", "ssl_prefer_server_ciphers", "on", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := agilityNotes("test.conf", []KeyValue{{Key: tt.key, Value: tt.value, Line: 3}})
			if tt.want == "" {
				if len(got) != 0 {
					t.Fatalf("want no note, got %q", got[0].RawIdentifier)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("want 1 note, got %d", len(got))
			}
			f := got[0]
			if !strings.HasPrefix(f.RawIdentifier, tt.want) {
				t.Errorf("RawIdentifier = %q, want prefix %q", f.RawIdentifier, tt.want)
			}
			if !f.IsAgilityNote() || f.Algorithm != nil {
				t.Errorf("note must carry no algorithm and be recognised as an agility note")
			}
			if f.AlgorithmSource != findings.AlgSourceConfig || f.Location.Line != 3 || f.Recommendation == "" {
				t.Errorf("unexpected note fields: %+v", f)
			}
		})
	}
}

func TestAgilityNotes_ArrayElementsAreOneList(t *testing.T) {
	hybrid := []KeyValue{
		{Key: "tls_params.ecdh_curves[0]", Value: "X25519MLKEM768", Line: 12},
		{Key: "tls_params.ecdh_curves[1]", Value: "P-256", Line: 13},
	}
	if got := agilityNotes("envoy.yaml", hybrid); len(got) != 0 {
		t.Fatalf("list with a hybrid element must not be flagged, got %q", got[0].RawIdentifier)
	}
	classical := []KeyValue{
		{Key: "tls_params.ecdh_curves[0]", Value: "X25519", Line: 12},
		{Key: "tls_params.ecdh_curves[1]", Value: "P-256", Line: 13},
		{Key: "server.ssl.enabled-protocols[0]", Value: "TLSv1.2", Line: 20},
	}
	got := agilityNotes("envoy.yaml", classical)
	if len(got) != 2 {
		t.Fatalf("want one note per list, got %d", len(got))
	}
	if got[0].Location.Line != 12 || !strings.HasPrefix(got[0].RawIdentifier, findings.AgilityNoteNoHybridKex+"tls_params.ecdh_curves=X25519:P-256") {
		t.Errorf("unexpected kex note: line %d %q", got[0].Location.Line, got[0].RawIdentifier)
	}
	if !strings.HasPrefix(got[1].RawIdentifier, findings.AgilityNoteTLSPinned) {
		t.Errorf("unexpected protocol note: %q", got[1].RawIdentifier)
	}
}
