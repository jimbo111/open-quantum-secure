package suricatalog

import (
	"bytes"
	"context"
	"fmt"
	"testing"
)

// mixedEveJSON builds an eve.json with the event mix of a production sensor:
// TLS events are a small minority among flow, dns, http and alert records.
func mixedEveJSON(lines int) []byte {
	var b bytes.Buffer
	b.Grow(lines * 420)
	for i := 0; i < lines; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", (i/250)%250, i%250)
		switch i % 20 {
		case 0: // 5% TLS
			fmt.Fprintf(&b, `{"timestamp":"2026-11-30T10:00:00.000000+0000","flow_id":%d,"in_iface":"eth0","event_type":"tls","src_ip":"10.0.0.5","src_port":%d,"dest_ip":"%s","dest_port":443,"proto":"TCP","tls":{"subject":"CN=host%d.example","issuerdn":"C=US, O=Example CA","serial":"0A:0B:0C","fingerprint":"aa:bb:cc","sni":"host%d.example","version":"TLS 1.3","cipher_suite":"TLS_AES_128_GCM_SHA256","notbefore":"2026-01-01T00:00:00","notafter":"2027-01-01T00:00:00","ja3":{"hash":"e7d705a3286e19ea42f587b344ee6865","string":"771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0"},"ja3s":{"hash":"f4febc55ea12b31ae17cfb7e614afda8","string":"771,4865,43-51"}}}`+"\n",
				i, 40000+i%20000, ip, i%500, i%500)
		case 1, 2, 3, 4, 5: // 25% dns
			fmt.Fprintf(&b, `{"timestamp":"2026-11-30T10:00:00.000000+0000","flow_id":%d,"in_iface":"eth0","event_type":"dns","src_ip":"10.0.0.5","src_port":%d,"dest_ip":"10.0.0.1","dest_port":53,"proto":"UDP","dns":{"version":2,"type":"answer","id":%d,"flags":"8180","qr":true,"rd":true,"ra":true,"rrname":"host%d.example","rrtype":"A","rcode":"NOERROR","answers":[{"rrname":"host%d.example","rrtype":"A","ttl":300,"rdata":"%s"}],"grouped":{"A":["%s"]}}}`+"\n",
				i, 40000+i%20000, i%65535, i%500, i%500, ip, ip)
		case 6, 7, 8: // 15% http
			fmt.Fprintf(&b, `{"timestamp":"2026-11-30T10:00:00.000000+0000","flow_id":%d,"in_iface":"eth0","event_type":"http","src_ip":"10.0.0.5","src_port":%d,"dest_ip":"%s","dest_port":80,"proto":"TCP","tx_id":0,"http":{"hostname":"host%d.example","url":"/api/v1/items?page=%d","http_user_agent":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":%d}}`+"\n",
				i, 40000+i%20000, ip, i%500, i, 1000+i%9000)
		case 9: // 5% alert
			fmt.Fprintf(&b, `{"timestamp":"2026-11-30T10:00:00.000000+0000","flow_id":%d,"in_iface":"eth0","event_type":"alert","src_ip":"10.0.0.5","src_port":%d,"dest_ip":"%s","dest_port":443,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2027865,"rev":3,"signature":"ET INFO Observed TLS traffic","category":"Misc activity","severity":3},"app_proto":"tls","flow":{"pkts_toserver":12,"pkts_toclient":10,"bytes_toserver":2400,"bytes_toclient":5600,"start":"2026-11-30T09:59:59.000000+0000"},"payload_printable":"................................................................"}`+"\n",
				i, 40000+i%20000, ip)
		default: // 50% flow
			fmt.Fprintf(&b, `{"timestamp":"2026-11-30T10:00:00.000000+0000","flow_id":%d,"in_iface":"eth0","event_type":"flow","src_ip":"10.0.0.5","src_port":%d,"dest_ip":"%s","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":14,"pkts_toclient":12,"bytes_toserver":2811,"bytes_toclient":6120,"start":"2026-11-30T09:59:58.000000+0000","end":"2026-11-30T10:00:00.000000+0000","age":2,"state":"closed","reason":"timeout","alerted":false},"tcp":{"tcp_flags":"1b","tcp_flags_ts":"1b","tcp_flags_tc":"1b","syn":true,"fin":true,"psh":true,"ack":true,"state":"closed"}}`+"\n",
				i, 40000+i%20000, ip)
		}
	}
	return b.Bytes()
}

// BenchmarkParseEveJSON_Mixed100k measures a full parse of a 100k-line mixed
// eve.json (5% TLS events).
func BenchmarkParseEveJSON_Mixed100k(b *testing.B) {
	data := mixedEveJSON(100_000)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		recs, err := parseEveJSON(context.Background(), bytes.NewReader(data))
		if err != nil {
			b.Fatal(err)
		}
		if len(recs) == 0 {
			b.Fatal("no TLS records parsed")
		}
	}
}
