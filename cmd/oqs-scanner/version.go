// version.go implements the `version` subcommand.

package main

import (
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"
)

// devVersion is reported when nothing identifies the build.
const devVersion = "dev"

// init resolves the package-level version before any command (or test) reads
// it. Link-time -X assignments are applied before init runs.
func init() {
	bi, _ := debug.ReadBuildInfo()
	version = resolveVersion(version, bi)
}

// resolveVersion returns the version this binary reports, from the most to
// the least authoritative source:
//
//  1. ldflags: the value injected by a release build (-X main.version=...);
//  2. the main module version recorded by the Go toolchain (`go install
//     module@v1.2.3`, or a VCS-stamped build), unless empty or "(devel)";
//  3. "dev+<12-char commit>", with "-dirty" when the tree had local changes;
//  4. "dev".
//
// bi may be nil (build info unavailable).
func resolveVersion(ldflags string, bi *debug.BuildInfo) string {
	if v := strings.TrimSpace(ldflags); v != "" {
		return v
	}
	if bi == nil {
		return devVersion
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	var revision string
	var modified bool
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return devVersion
	}
	if len(revision) > 12 {
		revision = revision[:12]
	}
	v := devVersion + "+" + revision
	if modified {
		v += "-dirty"
	}
	return v
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version and detected engines",
		RunE: func(cmd *cobra.Command, args []string) error {
			v := strings.TrimPrefix(version, "v")
			fmt.Printf("oqs-scanner v%s\n\n", v)

			orch, err := buildOrchestrator("")
			if err != nil {
				return err
			}
			fmt.Println("Engines:")
			for _, e := range orch.Engines() {
				status := "unavailable"
				if e.Available() {
					status = "available"
				}
				fmt.Printf("  %-15s tier=%-11s  status=%-11s  languages=%s\n",
					e.Name(),
					tierLabel(e.Tier()),
					status,
					strings.Join(e.SupportedLanguages(), ", "),
				)
			}
			return nil
		},
	}
}
