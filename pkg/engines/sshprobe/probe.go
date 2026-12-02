package sshprobe

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines/netutil"
)

const (
	// clientBanner is sent immediately after connection. We identify as the scanner
	// so server logs are unambiguous. RFC 4253 §4.2 allows any compliant string.
	clientBanner = "SSH-2.0-OQS-Scanner_1.0\r\n"

	// defaultTimeout caps the dial + banner + KEXINIT read per target.
	defaultTimeout = 10 * time.Second

	// kexinitCookieLen is the fixed 16-byte random cookie in SSH_MSG_KEXINIT.
	kexinitCookieLen = 16

	// kexinitNameListCount is the number of name-list fields before first_kex_packet_follows.
	// RFC 4253 §7.1: kex, host-key, enc-c2s, enc-s2c, mac-c2s, mac-s2c, comp-c2s, comp-s2c, lang-c2s, lang-s2c.
	kexinitNameListCount = 10

	// A1: preamble limits per RFC 4253 §4.2 (servers MAY send lines before the SSH- banner).
	maxBannerLines   = 10
	maxPreambleBytes = 8 * 1024
)

// ProbeResult captures the SSH KEXINIT data from a single endpoint.
type ProbeResult struct {
	Target     string // host:port as provided by caller
	ServerID   string // SSH identification string, e.g. "SSH-2.0-OpenSSH_9.0"
	KEXMethods []string
	// HostKeyAlgs is the server_host_key_algorithms name-list.
	HostKeyAlgs []string
	// Ciphers and MACs are the union of both directions, in server order.
	Ciphers []string
	MACs    []string
	Error   error
}

// kexInit holds the ten name-lists of an SSH_MSG_KEXINIT (RFC 4253 §7.1).
type kexInit struct {
	KEXMethods  []string
	HostKeyAlgs []string
	EncC2S      []string
	EncS2C      []string
	MACC2S      []string
	MACS2C      []string
	CompC2S     []string
	CompS2C     []string
	LangC2S     []string
	LangS2C     []string
}

// Ciphers returns the ciphers offered in either direction, without duplicates.
func (k kexInit) Ciphers() []string { return unionNames(k.EncC2S, k.EncS2C) }

// MACs returns the MACs offered in either direction, without duplicates.
func (k kexInit) MACs() []string { return unionNames(k.MACC2S, k.MACS2C) }

func unionNames(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, l := range [][]string{a, b} {
		for _, n := range l {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

// probeFn is the underlying per-endpoint probe function. Package-level variable
// so tests can inject a stub without real network connections (mirrors tlsprobe pattern).
var probeFn = probeSSH

// probeSSH connects to host:port, exchanges banners, reads SSH_MSG_KEXINIT,
// and extracts the kex_algorithms name-list. It does NOT negotiate a session.
func probeSSH(ctx context.Context, target string, timeout time.Duration, denyPrivate bool) ProbeResult {
	// A2: Parse host and port for DNS validation and pinned dialing.
	host, port, err := sshParseTarget(target)
	if err != nil {
		return ProbeResult{Target: target, Error: err}
	}

	// A2: Resolve and validate — blocks RFC 1918 / loopback IPs when denyPrivate is set.
	resolvedIP, err := netutil.ResolveAndValidate(ctx, host, denyPrivate)
	if err != nil {
		return ProbeResult{Target: target, Error: err}
	}

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(resolvedIP, port))
	if err != nil {
		return ProbeResult{Target: target, Error: fmt.Errorf("dial: %w", err)}
	}
	defer conn.Close()

	// A3: Context watchdog — closes the connection when ctx is cancelled so that
	// blocked reads return promptly. conn.SetDeadline is decoupled from ctx; without
	// this goroutine, orchestrator cancellations have up to timeout×ceil(n/5) lag.
	ctxDone := make(chan struct{})
	defer close(ctxDone)
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-ctxDone:
		}
	}()

	deadline := time.Now().Add(timeout)
	if err := conn.SetDeadline(deadline); err != nil {
		return ProbeResult{Target: target, Error: fmt.Errorf("set deadline: %w", err)}
	}

	// Step 1: Read server identification banner (A1: tolerates RFC 4253 preamble lines).
	serverID, err := readBannerWithPreamble(conn)
	if err != nil {
		return ProbeResult{Target: target, Error: fmt.Errorf("read server banner: %w", err)}
	}

	// B4: Reject SSH-1.x; only SSH-2.0 and SSH-1.99 are RFC 4253-compliant.
	if !strings.HasPrefix(serverID, "SSH-2.0-") && !strings.HasPrefix(serverID, "SSH-1.99-") {
		return ProbeResult{Target: target, Error: fmt.Errorf("unsupported SSH version in banner %q (only SSH-2.0 and SSH-1.99 accepted)", serverID)}
	}

	// Step 2: Send client identification banner.
	if _, err := conn.Write([]byte(clientBanner)); err != nil {
		return ProbeResult{Target: target, Error: fmt.Errorf("send client banner: %w", err)}
	}

	// Step 3: Read server's SSH_MSG_KEXINIT packet.
	// RFC 4253 §7.1: servers MUST send KEXINIT immediately after the banner.
	// Some implementations (e.g. dropbear) send version-probe lines first;
	// we skip any non-KEXINIT payloads up to a small limit.
	ki, err := readKEXInit(conn)
	if err != nil {
		return ProbeResult{Target: target, Error: err}
	}

	return ProbeResult{
		Target:      target,
		ServerID:    serverID,
		KEXMethods:  ki.KEXMethods,
		HostKeyAlgs: ki.HostKeyAlgs,
		Ciphers:     ki.Ciphers(),
		MACs:        ki.MACs(),
	}
}

// readBannerWithPreamble reads lines until an SSH-prefixed identification string
// is found, skipping up to maxBannerLines–1 RFC 4253 preamble lines first.
// Total preamble bytes are bounded by maxPreambleBytes to prevent amplification.
// The returned banner is validated for printable US-ASCII (B1: RFC 4253 §4.2).
func readBannerWithPreamble(r io.Reader) (string, error) {
	var totalBytes int
	for i := 0; i < maxBannerLines; i++ {
		line, err := readBanner(r)
		if err != nil {
			return "", err
		}
		totalBytes += len(line) + 2 // +2 for \r\n stripped by readBanner
		if totalBytes > maxPreambleBytes {
			return "", fmt.Errorf("banner preamble exceeded %d bytes", maxPreambleBytes)
		}
		if !strings.HasPrefix(line, "SSH-") {
			continue // preamble line — skip and read the next one
		}
		// B1: Validate banner contains only printable US-ASCII [0x20, 0x7E].
		for j := 0; j < len(line); j++ {
			b := line[j]
			if b < 0x20 || b > 0x7E {
				return "", fmt.Errorf("ssh banner contains non-printable byte 0x%02x at offset %d", b, j)
			}
		}
		return line, nil
	}
	return "", fmt.Errorf("no SSH banner found after %d preamble lines", maxBannerLines)
}

// readKEXInit reads SSH binary packets until it finds SSH_MSG_KEXINIT (type=20),
// then parses and returns its name-lists.
// B3: maxSkip reduced to 2 (real servers send KEXINIT first per RFC 4253 §7.1).
// B3: Cumulative skipped bytes capped at 64 KB to prevent attacker amplification.
func readKEXInit(conn net.Conn) (kexInit, error) {
	const (
		maxSkip      = 2         // B3: real SSH servers send KEXINIT first
		maxSkipBytes = 64 * 1024 // B3: per-connection amplification cap
	)
	var totalSkipped int
	for skip := 0; skip < maxSkip; skip++ {
		payload, err := readPacket(conn)
		if err != nil {
			return kexInit{}, fmt.Errorf("read packet: %w", err)
		}
		if len(payload) == 0 {
			continue
		}
		if payload[0] != sshMsgKexInit {
			totalSkipped += len(payload) + 8 // +8 approximates packet framing overhead
			if totalSkipped > maxSkipBytes {
				return kexInit{}, fmt.Errorf("exceeded %d byte limit waiting for KEXINIT", maxSkipBytes)
			}
			continue // skip non-KEXINIT packet
		}
		return parseKEXInit(payload)
	}
	return kexInit{}, fmt.Errorf("no SSH_MSG_KEXINIT received in first %d packets", maxSkip)
}

// parseKEXInitPayload returns only the kex_algorithms name-list of a KEXINIT
// payload. See parseKEXInit.
func parseKEXInitPayload(payload []byte) ([]string, error) {
	ki, err := parseKEXInit(payload)
	if err != nil {
		return nil, err
	}
	return ki.KEXMethods, nil
}

// parseKEXInit parses the ten name-lists of a KEXINIT payload.
// Payload layout (RFC 4253 §7.1):
//
//	[0]     byte SSH_MSG_KEXINIT (20)
//	[1..16] byte[16] cookie (random)
//	[17..]  name-list kex_algorithms
//	        name-list server_host_key_algorithms
//	        name-list encryption_algorithms (c2s, s2c)
//	        name-list mac_algorithms (c2s, s2c)
//	        name-list compression_algorithms (c2s, s2c)
//	        name-list languages (c2s, s2c)
//	        boolean first_kex_packet_follows
//	        uint32 reserved (0)
//
// kex_algorithms must parse. A malformed or truncated later list ends the
// parse without an error: the lists read so far are still worth reporting.
func parseKEXInit(payload []byte) (kexInit, error) {
	// Skip: type byte (1) + cookie (16).
	offset := 1 + kexinitCookieLen
	if offset > len(payload) {
		return kexInit{}, fmt.Errorf("KEXINIT payload too short (%d bytes)", len(payload))
	}

	var ki kexInit
	lists := [kexinitNameListCount]*[]string{
		&ki.KEXMethods, &ki.HostKeyAlgs, &ki.EncC2S, &ki.EncS2C, &ki.MACC2S,
		&ki.MACS2C, &ki.CompC2S, &ki.CompS2C, &ki.LangC2S, &ki.LangS2C,
	}
	for i, dst := range lists {
		names, next, err := parseNameList(payload, offset)
		if err != nil {
			if i == 0 {
				return kexInit{}, fmt.Errorf("parse kex_algorithms: %w", err)
			}
			break
		}
		*dst = names
		offset = next
	}
	return ki, nil
}

// sshParseTarget splits a target into host and port. Accepted forms:
// "host", "host:port", "[v6]", "[v6]:port", a bare IPv6 address, and
// "ssh://[user@]host[:port]". The port defaults to 22.
func sshParseTarget(target string) (host, port string, err error) {
	t := target
	if strings.Contains(t, "://") {
		u, perr := url.Parse(t)
		if perr != nil || u.Scheme != "ssh" {
			return "", "", fmt.Errorf("invalid SSH target %q: only ssh:// URLs are accepted", target)
		}
		t = u.Host
	}
	// A bare IPv6 address has several colons and no brackets; SplitHostPort
	// would reject it (or mistake its last group for a port).
	if ip := net.ParseIP(t); ip != nil {
		return t, "22", nil
	}
	if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
		t += ":22"
	}
	h, p, e := net.SplitHostPort(t)
	if e != nil {
		// Try adding default SSH port.
		h, p, e = net.SplitHostPort(t + ":22")
		if e != nil {
			return "", "", fmt.Errorf("invalid SSH target %q: %w", target, e)
		}
	}
	if h == "" {
		return "", "", fmt.Errorf("empty host in SSH target %q", target)
	}
	return h, p, nil
}
