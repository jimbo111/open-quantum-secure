package configscanner

import (
	"path/filepath"
	"strings"
)

// isHAProxyConfig reports whether path is an HAProxy configuration:
// haproxy.cfg anywhere, or any *.cfg under a directory named "haproxy"
// (conf.d-style split configs).
func isHAProxyConfig(path string) bool {
	slash := strings.ToLower(filepath.ToSlash(path))
	base := slash[strings.LastIndexByte(slash, '/')+1:]
	if base == "haproxy.cfg" {
		return true
	}
	if !strings.HasSuffix(base, ".cfg") {
		return false
	}
	for _, d := range strings.Split(filepath.ToSlash(filepath.Dir(slash)), "/") {
		if d == "haproxy" {
			return true
		}
	}
	return false
}

// haproxyInlineOptions are the TLS options of a bind / server /
// default-server line (and of ssl-default-bind-options /
// ssl-default-server-options) that take one argument naming algorithms or a
// protocol version. Each is emitted as its own key so the list-key layer
// decomposes it: "curves" (groups), "ciphers" / "ciphersuites" (suites),
// "ssl-min-ver" / "ssl-max-ver" (protocol).
var haproxyInlineOptions = map[string]bool{
	"curves": true, "ciphers": true, "ciphersuites": true,
	"ssl-min-ver": true, "ssl-max-ver": true,
}

// haproxyOptionLines are the keywords whose arguments are a run of options.
var haproxyOptionLines = map[string]bool{
	"bind": true, "server": true, "default-server": true, "server-template": true,
	"ssl-default-bind-options": true, "ssl-default-server-options": true,
}

// parseHAProxy parses an HAProxy configuration into key/value pairs.
//
//	global
//	    ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256
//	    ssl-default-bind-options ssl-min-ver TLSv1.0 no-tls-tickets
//	frontend fe
//	    bind :443 ssl crt /etc/site.pem curves X25519MLKEM768:X25519 ssl-min-ver TLSv1.2
//
// A "keyword args..." line becomes one pair (key = keyword), which covers the
// ssl-default-{bind,server}-{ciphers,ciphersuites,curves} settings. On the
// option lines the TLS options are picked out of the argument run instead,
// one pair each. Section headers and comments yield nothing.
func parseHAProxy(data []byte) ([]KeyValue, error) {
	var kvs []KeyValue
	for i, raw := range splitLines(data) {
		if len(kvs) >= maxHCLEntries {
			break
		}
		fields := strings.Fields(stripDirectiveComment(raw))
		if len(fields) < 2 {
			continue
		}
		if !haproxyOptionLines[fields[0]] {
			kvs = append(kvs, KeyValue{Key: fields[0], Value: strings.Join(fields[1:], " "), Line: i + 1})
			continue
		}
		for j := 1; j+1 < len(fields); j++ {
			if haproxyInlineOptions[fields[j]] {
				kvs = append(kvs, KeyValue{Key: fields[j], Value: stripQuotes(fields[j+1]), Line: i + 1})
				j++
			}
		}
	}
	return kvs, nil
}
