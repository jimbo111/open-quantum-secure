package quantum

import (
	"strings"
	"testing"
)

func TestLibraryPQCReadiness(t *testing.T) {
	tests := []struct {
		name            string
		library, ver    string
		purl            string
		wantOK          bool
		wantStatus      string
		wantMin         string
		wantNoteContain string
	}{
		{"openssl banner ready", "OpenSSL", "3.5.0", "", true, PQCReadyYes, "3.5.0", "ML-KEM"},
		{"openssl 3.0 not ready", "OpenSSL", "3.0.13", "", true, PQCReadyNo, "3.5.0", "upgrade OpenSSL 3.0.13 to >= 3.5.0"},
		{"openssl 1.1.1 letter suffix", "openssl", "1.1.1w", "", true, PQCReadyNo, "3.5.0", ""},
		{"openssl deb with epoch-less distro suffix", "libssl3", "3.0.13-0ubuntu3.5", "pkg:deb/ubuntu/libssl3@3.0.13-0ubuntu3.5?arch=amd64", true, PQCReadyNo, "3.5.0", ""},
		{"openssl no version", "OpenSSL", "", "", true, PQCReadyUnknown, "3.5.0", "version not determined"},
		{"openssl crate is a binding", "openssl", "0.10.66", "pkg:cargo/openssl@0.10.66", false, "", "", ""},
		{"go stdlib purl only", "stdlib", "", "pkg:golang/stdlib@1.23.4", true, PQCReadyNo, "1.24", "upgrade Go standard library 1.23.4 to >= 1.24"},
		{"go stdlib 1.24 ready, 1.26 groups later", "stdlib", "1.24.2", "pkg:golang/stdlib@1.24.2", true, PQCReadyYes, "1.24", "need >= 1.26"},
		{"go stdlib 1.26 ready", "stdlib", "go1.26.0", "", true, PQCReadyYes, "1.24", "X25519MLKEM768"},
		{"go toolchain rc", "stdlib", "go1.24rc1", "", true, PQCReadyYes, "1.24", ""},
		{"jdk 21", "openjdk", "21.0.4+7", "", true, PQCReadyNo, "24", "JEP 496"},
		{"jdk 24 ready, hybrid TLS later", "jdk", "24.0.1", "", true, PQCReadyYes, "24", "JEP 527"},
		{"jdk deb package", "openjdk-17-jre-headless", "17.0.9+9-1", "pkg:deb/debian/openjdk-17-jre-headless@17.0.9%2B9-1", true, PQCReadyNo, "24", ""},
		{"bcprov maven purl 1.78", "org.bouncycastle:bcprov-jdk18on", "", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar", true, PQCReadyNo, "1.79", "upgrade Bouncy Castle (bcprov) 1.78 to >= 1.79"},
		{"bcprov 1.78.1 still not ready", "bcprov-jdk18on", "1.78.1", "", true, PQCReadyNo, "1.79", ""},
		{"bcprov 1.79 ready", "org.bouncycastle:bcprov-jdk18on", "1.79", "", true, PQCReadyYes, "1.79", "FIPS 203"},
		{"bcprov jdk15on never ready", "org.bouncycastle:bcprov-jdk15on", "1.70", "", true, PQCReadyNo, "1.79", "-jdk18on"},
		{"bctls 1.80 not hybrid", "org.bouncycastle:bctls-jdk18on", "1.80", "", true, PQCReadyNo, "1.81", "X25519MLKEM768"},
		{"bctls 1.81", "bctls-jdk18on", "1.81", "", true, PQCReadyYes, "1.81", ""},
		{"openssh 9.6p1 with epoch", "openssh-server", "1:9.6p1-3ubuntu13", "", true, PQCReadyNo, "10.0", "mlkem768x25519-sha256"},
		{"openssh 10.0", "OpenSSH", "10.0p2", "", true, PQCReadyYes, "10.0", ""},
		{"liboqs 0.11", "liboqs", "0.11.0", "", true, PQCReadyNo, "0.12.0", "FIPS 204"},
		{"liboqs 0.12", "liboqs", "0.12.0", "", true, PQCReadyYes, "0.12.0", ""},
		{"rustls old flagged uncertain", "rustls", "0.23.20", "pkg:cargo/rustls@0.23.20", true, PQCReadyNo, "0.23.27", "verify before relying"},
		{"rustls new", "rustls", "0.23.27", "", true, PQCReadyYes, "0.23.27", "aws-lc-rs"},
		{".net 8", "Microsoft.NETCore.App", "8.0.11", "", true, PQCReadyNo, "10.0", "MLKem"},
		{".net 10", "Microsoft.NETCore.App.Runtime.linux-x64", "10.0.0", "", true, PQCReadyYes, "10.0", ""},
		{"aws-lc-rs is known but unpinned", "aws-lc-rs", "1.9.0", "pkg:cargo/aws-lc-rs@1.9.0", true, PQCReadyUnknown, "", "changelog"},
		{"unparseable version", "OpenSSL", "latest", "", true, PQCReadyUnknown, "3.5.0", "not understood"},
		{"library not in table", "github.com/golang-jwt/jwt/v5", "5.2.1", "", false, "", "", ""},
		{"x/crypto not in table", "golang.org/x/crypto", "0.31.0", "pkg:golang/golang.org/x/crypto@v0.31.0", false, "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := LibraryPQCReadiness(tt.library, tt.ver, tt.purl)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v (%+v)", ok, tt.wantOK, got)
			}
			if !ok {
				return
			}
			if got.Status != tt.wantStatus || got.MinVersion != tt.wantMin {
				t.Errorf("got status=%q min=%q, want status=%q min=%q (note %q)", got.Status, got.MinVersion, tt.wantStatus, tt.wantMin, got.Note)
			}
			if tt.wantNoteContain != "" && !strings.Contains(got.Note, tt.wantNoteContain) {
				t.Errorf("note %q does not contain %q", got.Note, tt.wantNoteContain)
			}
		})
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.24", "1.24.0", 0, true},
		{"1.23.12", "1.24", -1, true},
		{"go1.25.0", "1.24", 1, true},
		{"devel go1.26-abcdef", "1.26", 0, true},
		{"v0.23.27", "0.23.9", 1, true},
		{"3.0.13-0ubuntu3.5", "3.5.0", -1, true},
		{"1:9.6p1-3", "10.0", -1, true},
		{"10.0p2", "10.0", 0, true},
		{"17.0.9+9", "24", -1, true},
		{"1.1.1w", "1.1.1", 0, true},
		{"", "1.0", 0, false},
		{"latest", "1.0", 0, false},
	}
	for _, tt := range tests {
		got, ok := CompareVersions(tt.a, tt.b)
		if got != tt.want || ok != tt.ok {
			t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d, %v", tt.a, tt.b, got, ok, tt.want, tt.ok)
		}
	}
}

func TestPURLVersion(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78?type=jar": "1.78",
		"pkg:npm/%40noble/curves@1.4.0":                           "1.4.0",
		"pkg:golang/stdlib@1.23.4":                                "1.23.4",
		"pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64":      "3.0.15-1~deb12u1",
		"pkg:npm/left-pad":                                        "",
		"not-a-purl@1.0":                                          "",
	} {
		if got := PURLVersion(purl); got != want {
			t.Errorf("PURLVersion(%q) = %q, want %q", purl, got, want)
		}
	}
}
