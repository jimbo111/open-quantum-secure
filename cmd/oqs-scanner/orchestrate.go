// orchestrate.go wires up the scanner orchestrator and its engine set.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/astgrep"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/binaryscanner"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/cbomkit"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/cdxgen"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/cipherscope"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/configscanner"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/cryptodeps"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/cryptoscan"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/ctlookup"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/keyfile"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/semgrep"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/sshprobe"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/suricatalog"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/syft"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/tlsprobe"
	"github.com/jimbo111/open-quantum-secure/pkg/engines/zeeklog"
	"github.com/jimbo111/open-quantum-secure/pkg/findings"
	"github.com/jimbo111/open-quantum-secure/pkg/orchestrator"
)

func engineDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(exe), "engines")
}

// buildOrchestrator wires every engine, resolving subprocess engine binaries
// from enginesSearchDirs(scanTarget). scanTarget is the absolute directory
// about to be scanned ("" when nothing is scanned, e.g. `version`); engine
// directories inside it are never trusted.
func buildOrchestrator(scanTarget string) (*orchestrator.Orchestrator, error) {
	return buildOrchestratorWithProgress(scanTarget, nil)
}

// progressEngine decorates an engine so each Scan reports its completion
// (name, elapsed time, finding count or failure) on w as soon as it returns.
// Engines run in parallel and the slow ones (semgrep, cdxgen) can take
// minutes; without these lines a long scan is indistinguishable from a hang.
type progressEngine struct {
	engines.Engine
	w io.Writer
}

func (p progressEngine) Scan(ctx context.Context, opts engines.ScanOptions) ([]findings.UnifiedFinding, error) {
	start := time.Now()
	res, err := p.Engine.Scan(ctx, opts)
	elapsed := time.Since(start).Round(time.Millisecond)
	if err != nil {
		fmt.Fprintf(p.w, "  ✗ %s failed after %s\n", p.Engine.Name(), elapsed)
	} else {
		fmt.Fprintf(p.w, "  ✓ %s done in %s (%d raw finding(s))\n", p.Engine.Name(), elapsed, len(res))
	}
	return res, err
}

// buildOrchestratorWithProgress is buildOrchestrator with per-engine
// completion lines written to progress (nil disables them).
func buildOrchestratorWithProgress(scanTarget string, progress io.Writer) (*orchestrator.Orchestrator, error) {
	dirs, err := enginesSearchDirs(scanTarget)
	if err != nil {
		return nil, err
	}

	// Tier 1: Pattern/AST engines
	cs := cipherscope.New(dirs...)
	cscan := cryptoscan.New(dirs...)
	ag := astgrep.New(dirs...)

	// Tier 2: Taint/flow engines
	sg := semgrep.New(dirs...)

	// Tier 3: SCA / supply-chain engines
	cdeps := cryptodeps.New(dirs...)
	cdx := cdxgen.New(dirs...)
	sy := syft.New(dirs...)
	cbk := cbomkit.New(dirs...)

	// Tier 4: Binary scanning engine (pure Go, always available)
	bs := binaryscanner.New()

	// Tier 1: Config file scanner (pure Go, always available)
	cfgs := configscanner.New()

	// Tier 1: Key/certificate file inventory engine (pure Go, always available)
	kf := keyfile.New()

	// Tier 5: TLS probe engine (pure Go, always available)
	tlsp := tlsprobe.New()

	// Tier 5: CT log lookup engine (pure Go, always available)
	// Registered after tls-probe so the orchestrator's two-pass network loop
	// runs tls-probe first and can enrich ct-lookup with ECH hostnames.
	ct := ctlookup.New()

	// Tier 5: SSH probe engine (pure Go, always available; Sprint 4).
	sshp := sshprobe.New()

	// Tier 5: Zeek log ingestion engine (pure Go, always available; Sprint 5).
	// Reads ssl.log + x509.log produced by Zeek network monitoring.
	zeek := zeeklog.New()

	// Tier 5: Suricata eve.json log ingestion engine (pure Go, always available; Sprint 6).
	suri := suricatalog.New()

	all := []engines.Engine{cs, cscan, ag, sg, cdeps, cdx, sy, cbk, bs, cfgs, kf, tlsp, ct, sshp, zeek, suri}
	if progress != nil {
		for i, e := range all {
			all[i] = progressEngine{Engine: e, w: progress}
		}
	}
	return orchestrator.New(all...), nil
}

// applyNoConfigSuppressionPolicy makes --no-config also ignore the scanned
// repository's .oqs-ignore file, so an untrusted repo cannot silently hide
// findings from a CI gate that deliberately skipped its config.
//
// TODO(X2): engines.ScanOptions.IgnoreRepoSuppressions is introduced by the
// pipeline work item X2. Until that lands in this tree the field does not
// exist, so it is set reflectively: a no-op (returns false) today, effective
// as soon as the field is merged. Replace with a plain
// `opts.IgnoreRepoSuppressions = noConfig` once X2 is in.
func applyNoConfigSuppressionPolicy(opts *engines.ScanOptions, noConfig bool) bool {
	f := reflect.ValueOf(opts).Elem().FieldByName("IgnoreRepoSuppressions")
	if !f.IsValid() || f.Kind() != reflect.Bool || !f.CanSet() {
		return false
	}
	f.SetBool(noConfig)
	return true
}

// engineVersionsHash computes a stable SHA-256 hex digest over the
// name→version map of the provided engines. The sort order is deterministic
// (sorted by name) so the same set of engine versions always produces the
// same hash, regardless of map iteration order.
func engineVersionsHash(engs []engines.Engine) string {
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(engs))
	for _, e := range engs {
		pairs = append(pairs, kv{e.Name(), e.Version()})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].k < pairs[j].k })

	var sb strings.Builder
	for _, p := range pairs {
		sb.WriteString(p.k)
		sb.WriteByte('=')
		sb.WriteString(p.v)
		sb.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:])
}
