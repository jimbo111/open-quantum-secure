package configscanner

import (
	"fmt"
	"testing"
)

// benchPairs builds n key-value pairs shaped like a large flattened
// application config: mostly non-crypto keys (which is what real configs
// look like and what the matcher must reject cheaply), with a crypto entry
// roughly every tenth pair.
func benchPairs(n int) []KeyValue {
	nonCrypto := []struct{ k, v string }{
		{"spring.datasource.hikari.maximumPoolSize", "20"},
		{"server.tomcat.threads.max", "200"},
		{"logging.level.org.springframework.web", "INFO"},
		{"management.endpoints.web.exposure.include", "health,info"},
		{"app.featureFlags.enableNewCheckout", "true"},
		{"services[%d].image.repository", "registry.example.com/team/app"},
		{"resources.limits.memory", "512Mi"},
		{"metadata.labels.app.kubernetes.io/name", "payments"},
		{"spec.template.spec.containers[%d].name", "sidecar"},
	}
	crypto := []struct{ k, v string }{
		{"server.ssl.enabled-protocols", "TLSv1.2,TLSv1.3"},
		{"security.jwt.rsa.key-size", "2048"},
		{"encryption.algorithm", "AES-256-GCM"},
		{"ssl_ciphers", "ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA"},
		{"resource.google_kms_crypto_key.k.version_template.algorithm", "PQ_SIGN_ML_DSA_65"},
	}
	out := make([]KeyValue, 0, n)
	for i := 0; i < n; i++ {
		var k, v string
		if i%10 == 9 {
			c := crypto[(i/10)%len(crypto)]
			k, v = c.k, c.v
		} else {
			c := nonCrypto[i%len(nonCrypto)]
			k, v = c.k, c.v
			if c.k[len(c.k)-1] != 'e' || i%2 == 0 {
				k = fmt.Sprintf("block%d.", i%97) + k
			}
			if i%9 == 5 || i%9 == 8 {
				k = fmt.Sprintf(k, i%7)
			}
		}
		out = append(out, KeyValue{Key: k, Value: v, Line: i + 1})
	}
	return out
}

// BenchmarkMatchCryptoParams measures vocabulary matching over 50k
// key-value pairs (one op = one full 50k-pair pass).
func BenchmarkMatchCryptoParams(b *testing.B) {
	pairs := benchPairs(50000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if fds := matchCryptoParams("bench.yml", pairs); len(fds) == 0 {
			b.Fatal("benchmark fixture produced no findings")
		}
	}
}
