// engines.go implements the `engines` subcommand family (list/doctor/install/update).

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
	"github.com/jimbo111/open-quantum-secure/pkg/enginemgr"
	"github.com/jimbo111/open-quantum-secure/pkg/engines"
	"github.com/jimbo111/open-quantum-secure/pkg/orchestrator"
)

// enginesCmd returns the parent "engines" command with list/doctor/install subcommands.
func enginesCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "engines",
		Short: "Manage and inspect scanner engine binaries",
	}
	cmd.AddCommand(enginesListCmd())
	cmd.AddCommand(enginesDoctorCmd())
	cmd.AddCommand(enginesInstallCmd())
	cmd.AddCommand(enginesUpdateCmd())
	return cmd
}

// enginesDirFlag backs the root-level --engines-dir flag: an explicit,
// operator-chosen directory holding engine binaries (and optional
// astgrep-rules/ / semgrep-rules/ overrides).
var enginesDirFlag string

// enginesDirEnv is the environment-variable form of --engines-dir.
const enginesDirEnv = "OQS_ENGINES_DIR"

// cmdContext returns the command's context (the SIGINT/SIGTERM-aware context
// installed by main) or context.Background() when the command was built
// without one (unit tests calling RunE directly).
func cmdContext(cmd *cobra.Command) context.Context {
	if cmd != nil {
		if ctx := cmd.Context(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

// enginesSearchDirs returns the directories searched for engine binaries and
// external rule packs, most-trusted-first:
//
//  1. the explicit --engines-dir / OQS_ENGINES_DIR directory, if any
//  2. the per-user engine cache (~/.oqs/cache/engines)
//  3. <dir of the oqs-scanner executable>/engines
//
// The working directory is deliberately NOT searched. It used to be
// ("./engines"), which let a scanned repository or pull request ship
// engines/ast-grep (or engines/astgrep-rules) and have it executed, or its
// detection rules replaced, with the CI job's secrets in scope — even under
// --no-config. For the same reason any candidate that lies inside scanTarget
// is rejected: the explicit directory with an error (the operator asked for
// something unsafe), the implicit ones silently skipped with a warning.
// scanTarget is "" for commands that do not scan (engines list/doctor).
func enginesSearchDirs(scanTarget string) ([]string, error) {
	var dirs []string

	explicit := enginesDirFlag
	if explicit == "" {
		explicit = os.Getenv(enginesDirEnv)
	}
	if explicit != "" {
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return nil, fmt.Errorf("resolve engines dir %q: %w", explicit, err)
		}
		if info, err := os.Stat(abs); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("engines dir %s is not a directory (from --engines-dir / %s)", abs, enginesDirEnv)
		}
		if pathInside(abs, scanTarget) {
			return nil, fmt.Errorf("refusing engines dir %s: it is inside the scan target %s, so the scanned code could supply the binaries that scan it; move the engines outside the scanned tree", abs, scanTarget)
		}
		dirs = append(dirs, abs)
	}

	for _, dir := range []string{config.EngineCacheDir(), engineDir()} {
		// A relative dir (config.ConfigDir falls back to ".oqs" when the home
		// directory is unknown) would resolve against the working directory —
		// i.e. the scanned checkout in CI — so it is never trusted.
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		if pathInside(dir, scanTarget) {
			if _, err := os.Stat(dir); err == nil {
				fmt.Fprintf(os.Stderr, "WARNING: ignoring engines directory %s — it is inside the scan target (use --engines-dir with a directory outside the scanned tree).\n", dir)
			}
			continue
		}
		dirs = append(dirs, dir)
	}
	return dirs, nil
}

// pathInside reports whether dir is root itself or lies beneath it. Both sides
// are symlink-resolved when possible so a link pointing back into the scanned
// tree does not slip through. An empty root never contains anything.
func pathInside(dir, root string) bool {
	if dir == "" || root == "" {
		return false
	}
	resolve := func(p string) string {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return real
		}
		// The leaf may not exist yet; resolve the deepest existing ancestor.
		parent, leaf := filepath.Split(filepath.Clean(p))
		if parent != "" && parent != p {
			if real, err := filepath.EvalSymlinks(filepath.Clean(parent)); err == nil {
				return filepath.Join(real, leaf)
			}
		}
		return filepath.Clean(p)
	}
	rel, err := filepath.Rel(resolve(root), resolve(dir))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// engineFact is what an engine instance says about itself.
type engineFact struct {
	tier      string
	languages string
}

// liveEngineFacts returns tier and supported languages per engine name as
// reported by the engine implementations (for ast-grep: the languages of
// the embedded rule files). Empty when the engines cannot be constructed.
func liveEngineFacts() map[string]engineFact {
	facts := map[string]engineFact{}
	orch, err := buildOrchestrator("")
	if err != nil {
		return facts
	}
	for _, e := range orch.Engines() {
		langs := strings.Join(e.SupportedLanguages(), ", ")
		if langs == "" && e.Tier() == engines.Tier5Network {
			langs = "(network)"
		}
		facts[e.Name()] = engineFact{tier: tierLabel(e.Tier()), languages: langs}
	}
	return facts
}

func enginesListCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List all known engines and their availability",
		RunE: func(cmd *cobra.Command, args []string) error {
			searchDirs, err := enginesSearchDirs("")
			if err != nil {
				return err
			}
			statuses := enginemgr.CheckAll(searchDirs)
			reg := enginemgr.Registry()

			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(statuses)
			}

			w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ENGINE\tTIER\tSTATUS\tVERSION\tLANGUAGES")

			// Build a lookup for registry info by name.
			infoByName := make(map[string]enginemgr.EngineInfo, len(reg))
			for _, e := range reg {
				infoByName[e.Name] = e
			}

			// Tier and languages come from the engines themselves, the same
			// source `version` and `scan` print, so the three cannot disagree.
			live := liveEngineFacts()

			for _, s := range statuses {
				info := infoByName[s.Name]

				statusStr := "missing"
				versionStr := "—"
				if s.Available {
					statusStr = "available"
					versionStr = s.Version
				}

				tier := tierLabel(engines.Tier(info.Tier))
				langs := strings.Join(info.Languages, ", ")
				if fact, ok := live[s.Name]; ok {
					tier, langs = fact.tier, fact.languages
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
					s.Name, tier, statusStr, versionStr, langs)
			}

			return w.Flush()
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "Output as JSON array")
	return cmd
}

func enginesDoctorCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Run health checks on all engines and report issues",
		RunE: func(cmd *cobra.Command, args []string) error {
			reg := enginemgr.Registry()
			searchDirs, err := enginesSearchDirs("")
			if err != nil {
				return err
			}
			statuses := enginemgr.CheckAll(searchDirs)

			// Build registry lookup.
			infoByName := make(map[string]enginemgr.EngineInfo, len(reg))
			for _, e := range reg {
				infoByName[e.Name] = e
			}

			fmt.Fprintln(os.Stderr, "Checking engines...")

			available := 0
			for _, s := range statuses {
				info := infoByName[s.Name]
				if s.Available {
					available++
					fmt.Fprintf(os.Stderr, "  \u2713 %-16s %-10s %s\n", s.Name, s.Version, s.Path)
				} else {
					fmt.Fprintf(os.Stderr, "  \u2717 %-16s not found \u2014 install with: %s\n",
						s.Name, info.InstallHint)
				}
			}

			fmt.Fprintf(os.Stderr, "\n%d/%d engines available\n", available, len(statuses))
			return nil
		},
	}
}

func enginesInstallCmd() *cobra.Command {
	var (
		all                 bool
		force               bool
		manifestURL         string
		offline             bool
		allowUnverified     bool
		allowUnpinnedRemote bool
	)

	cmd := &cobra.Command{
		Use:   "install [name...]",
		Short: "Download and install engine binaries to ~/.oqs/cache/engines/",
		Long: `Download pre-built engine binaries to ~/.oqs/cache/engines/.

Engines marked as not downloadable (e.g. semgrep, cdxgen) will print
installation instructions instead. Embedded engines (binary-scanner,
config-scanner) are silently skipped.

Examples:
  oqs-scanner engines install --all
  oqs-scanner engines install cipherscope cryptoscan
  oqs-scanner engines install --all --force`,
		RunE: func(cmd *cobra.Command, args []string) error {
			reg := enginemgr.Registry()

			installDir, err := enginemgr.InstallDir()
			if err != nil {
				return fmt.Errorf("resolve install dir: %w", err)
			}

			// Build registry lookup.
			infoByName := make(map[string]enginemgr.EngineInfo, len(reg))
			for _, e := range reg {
				infoByName[e.Name] = e
			}

			var targets []enginemgr.EngineInfo
			if all {
				targets = reg
			} else {
				if len(args) == 0 {
					return fmt.Errorf("specify at least one engine name or use --all\n\nAvailable engines: %s",
						engineNames(reg))
				}
				for _, name := range args {
					info, ok := infoByName[name]
					if !ok {
						return fmt.Errorf("unknown engine %q — available: %s", name, engineNames(reg))
					}
					targets = append(targets, info)
				}
			}

			// Load manifest: embedded by default, a validated remote one on request.
			ctx := cmdContext(cmd)

			manifest, err := loadEngineManifest(ctx, os.Stderr, manifestURL, offline, allowUnpinnedRemote)
			if err != nil {
				return err
			}

			// Separate downloadable, hint-only, and embedded engines.
			var downloadable []enginemgr.EngineInfo
			var hintOnly []enginemgr.EngineInfo
			var embedded []string

			for _, info := range targets {
				if info.BinaryName == "" {
					embedded = append(embedded, info.Name)
					continue
				}
				entry, ok := manifest.Engines[info.Name]
				if !ok || !entry.DownloadSupported {
					hintOnly = append(hintOnly, info)
					continue
				}
				downloadable = append(downloadable, info)
			}

			// Print install hints for non-downloadable engines.
			for _, info := range hintOnly {
				hint := info.InstallHint
				if entry, ok := manifest.Engines[info.Name]; ok && entry.InstallHintOverride != "" {
					hint = entry.InstallHintOverride
				}
				fmt.Fprintf(os.Stderr, "%s: not available for download. Install manually:\n", info.Name)
				for _, line := range strings.Split(hint, "\n") {
					fmt.Fprintf(os.Stderr, "  %s\n", line)
				}
				fmt.Fprintln(os.Stderr)
			}

			if len(downloadable) == 0 {
				if len(embedded) > 0 {
					fmt.Fprintf(os.Stderr, "Note: %s already built-in (no download needed).\n",
						strings.Join(embedded, ", "))
				}
				if len(hintOnly) > 0 && len(embedded) == 0 {
					return fmt.Errorf("no engines available for download")
				}
				if len(hintOnly) == 0 && len(embedded) == 0 {
					fmt.Fprintln(os.Stderr, "Nothing to download.")
				}
				return nil
			}

			// In offline mode, we can't download binaries.
			if offline {
				fmt.Fprintln(os.Stderr, "Offline mode: skipping binary downloads.")
				for _, info := range downloadable {
					fmt.Fprintf(os.Stderr, "  — %s: would download (use without --offline)\n", info.Name)
				}
				return nil
			}

			// Long timeout for binary downloads with HTTPS redirect enforcement.
			downloadClient := enginemgr.SecureHTTPClient(5 * time.Minute)

			fmt.Fprintf(os.Stderr, "Downloading %d engine(s) to %s...\n", len(downloadable), installDir)

			// Mutex protects concurrent progress writes to stderr.
			var progressMu sync.Mutex
			results := enginemgr.DownloadEngines(ctx, downloadable, manifest, enginemgr.DownloadOptions{
				InstallDir:      installDir,
				Force:           force,
				AllowUnverified: allowUnverified,
				HTTPClient:      downloadClient,
				ProgressFunc: func(engine string, bytesRead int64) {
					progressMu.Lock()
					fmt.Fprintf(os.Stderr, "\r  %s: %d bytes downloaded", engine, bytesRead)
					progressMu.Unlock()
				},
			})

			// Print results.
			hasErr := false
			noVerifiedBuild := false
			for _, r := range results {
				if errors.Is(r.Err, enginemgr.ErrUnverified) {
					// No pinned checksum: never install, but tell the user
					// exactly how to get the engine another way.
					if printUnverifiedRefusal(os.Stderr, infoByName[r.Name], r) {
						noVerifiedBuild = true
					}
					// Under --all a refusal is a skip, not a failure: the
					// engines that could be verified were still installed.
					if !all {
						hasErr = true
					}
				} else if r.Err != nil {
					fmt.Fprintf(os.Stderr, "\n  ✗ %s: %s\n", r.Name, r.ErrMsg)
					hasErr = true
				} else if r.Skipped {
					fmt.Fprintf(os.Stderr, "\n  — %s v%s: already installed (use --force to reinstall)\n", r.Name, r.Version)
				} else {
					fmt.Fprintf(os.Stderr, "\n  ✓ %s v%s: installed (%d bytes)\n", r.Name, r.Version, r.BytesRead)
					if r.WarnMsg != "" {
						fmt.Fprintf(os.Stderr, "    ⚠ %s\n", r.WarnMsg)
					}
				}
			}

			if noVerifiedBuild {
				printNoVerifiedBuildGuidance(os.Stderr)
			}

			if len(embedded) > 0 {
				fmt.Fprintf(os.Stderr, "\nNote: %s already built-in (no download needed).\n",
					strings.Join(embedded, ", "))
			}

			if hasErr {
				return fmt.Errorf("some engines failed to install")
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "Install all downloadable engines")
	cmd.Flags().BoolVar(&force, "force", false, "Re-download even if binary already exists")
	addManifestFlags(cmd, &manifestURL, &offline, &allowUnpinnedRemote)
	cmd.Flags().BoolVar(&allowUnverified, "allow-unverified", false, "Install binaries whose manifest entry has no SHA-256 (UNSAFE: integrity cannot be verified)")

	return cmd
}

// printUnverifiedRefusal explains a refused install (manifest entry without a
// real SHA-256) and prints the manual install commands for the engine when
// any exist. It returns true when the engine has no manual route, so the
// caller can print the shared guidance once.
func printUnverifiedRefusal(w io.Writer, info enginemgr.EngineInfo, r enginemgr.DownloadResult) bool {
	hint := enginemgr.ManualInstallHint(info)
	if hint == "" {
		fmt.Fprintf(w, "\n  ✗ %s: not installed — no verified build is published for this platform (optional engine).\n", r.Name)
		return true
	}
	fmt.Fprintf(w, "\n  ✗ %s: not installed — the manifest has no verified checksum for this platform.\n", r.Name)
	fmt.Fprintf(w, "    Install it manually instead:\n")
	for _, line := range strings.Split(hint, "\n") {
		fmt.Fprintf(w, "      %s\n", strings.TrimSpace(line))
	}
	return false
}

// printNoVerifiedBuildGuidance follows one or more refusals of engines that
// have no manual install route.
func printNoVerifiedBuildGuidance(w io.Writer) {
	fmt.Fprintf(w, "\nEngines without a verified build are optional. For source-code analysis install:\n")
	fmt.Fprintf(w, "  oqs-scanner engines install astgrep    # verified upstream release\n")
	fmt.Fprintf(w, "  pip install semgrep                    # or: pipx install semgrep, brew install semgrep\n")
	fmt.Fprintf(w, "(--allow-unverified installs without integrity verification; not recommended.)\n")
}

func enginesUpdateCmd() *cobra.Command {
	var (
		all                 bool
		manifestURL         string
		offline             bool
		asJSON              bool
		dryRun              bool
		allowUnverified     bool
		allowUnpinnedRemote bool
	)

	cmd := &cobra.Command{
		Use:   "update [name...]",
		Short: "Update installed engines to latest versions from manifest",
		Long: `Check for newer engine versions in the manifest and download updates.

Only engines that are already installed AND have a newer version in the
manifest are updated. Non-downloadable engines (semgrep, cdxgen) show
the recommended install command for the manifest version.

Examples:
  oqs-scanner engines update --all
  oqs-scanner engines update cipherscope cryptoscan
  oqs-scanner engines update --all --dry-run`,
		RunE: func(cmd *cobra.Command, args []string) error {
			reg := enginemgr.Registry()

			// Build registry lookup.
			infoByName := make(map[string]enginemgr.EngineInfo, len(reg))
			for _, e := range reg {
				infoByName[e.Name] = e
			}

			var targets []enginemgr.EngineInfo
			if all {
				targets = reg
			} else {
				if len(args) == 0 {
					return fmt.Errorf("specify at least one engine name or use --all\n\nAvailable engines: %s",
						engineNames(reg))
				}
				for _, name := range args {
					info, ok := infoByName[name]
					if !ok {
						return fmt.Errorf("unknown engine %q — available: %s", name, engineNames(reg))
					}
					targets = append(targets, info)
				}
			}

			// Load manifest.
			ctx := cmdContext(cmd)
			manifest, err := loadEngineManifest(ctx, os.Stderr, manifestURL, offline, allowUnpinnedRemote)
			if err != nil {
				return err
			}

			// Check for updates.
			searchDirs, err := enginesSearchDirs("")
			if err != nil {
				return err
			}
			checks := enginemgr.CheckForUpdates(ctx, targets, manifest, searchDirs)

			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(checks)
			}

			// Collect engines that need updating.
			var toUpdate []enginemgr.EngineInfo
			for _, uc := range checks {
				switch {
				case uc.UpdateAvailable:
					fmt.Fprintf(os.Stderr, "  ↑ %s: %s → %s\n", uc.Name, uc.InstalledVersion, uc.ManifestVersion)
					toUpdate = append(toUpdate, infoByName[uc.Name])
				case uc.Installed:
					fmt.Fprintf(os.Stderr, "  ✓ %s: %s (up to date)\n", uc.Name, uc.InstalledVersion)
				case uc.Reason == "not installed":
					fmt.Fprintf(os.Stderr, "  — %s: not installed (use 'engines install' first)\n", uc.Name)
				case uc.Reason == "not available for download":
					entry := manifest.Engines[uc.Name]
					hint := infoByName[uc.Name].InstallHint
					if entry.InstallHintOverride != "" {
						hint = entry.InstallHintOverride
					}
					fmt.Fprintf(os.Stderr, "  — %s: manual update needed (manifest: %s)\n", uc.Name, uc.ManifestVersion)
					for _, line := range strings.Split(hint, "\n") {
						fmt.Fprintf(os.Stderr, "    %s\n", line)
					}
				default:
					fmt.Fprintf(os.Stderr, "  — %s: %s\n", uc.Name, uc.Reason)
				}
			}

			if len(toUpdate) == 0 {
				fmt.Fprintln(os.Stderr, "\nAll engines are up to date.")
				return nil
			}

			if dryRun {
				fmt.Fprintf(os.Stderr, "\nDry run: %d engine(s) would be updated.\n", len(toUpdate))
				return nil
			}

			if offline {
				fmt.Fprintf(os.Stderr, "\nOffline mode: skipping binary downloads.\n")
				for _, info := range toUpdate {
					fmt.Fprintf(os.Stderr, "  — %s: would update (use without --offline)\n", info.Name)
				}
				return nil
			}

			// Download updates with Force=true.
			installDir, err := enginemgr.InstallDir()
			if err != nil {
				return fmt.Errorf("resolve install dir: %w", err)
			}

			downloadClient := enginemgr.SecureHTTPClient(5 * time.Minute)
			fmt.Fprintf(os.Stderr, "\nUpdating %d engine(s)...\n", len(toUpdate))

			var progressMu sync.Mutex
			results := enginemgr.DownloadEngines(ctx, toUpdate, manifest, enginemgr.DownloadOptions{
				InstallDir:      installDir,
				Force:           true,
				AllowUnverified: allowUnverified,
				HTTPClient:      downloadClient,
				ProgressFunc: func(engine string, bytesRead int64) {
					progressMu.Lock()
					fmt.Fprintf(os.Stderr, "\r  %s: %d bytes downloaded", engine, bytesRead)
					progressMu.Unlock()
				},
			})

			hasErr := false
			for _, r := range results {
				if r.Err != nil {
					fmt.Fprintf(os.Stderr, "\n  ✗ %s: %s\n", r.Name, r.ErrMsg)
					hasErr = true
				} else {
					fmt.Fprintf(os.Stderr, "\n  ✓ %s v%s: updated (%d bytes)\n", r.Name, r.Version, r.BytesRead)
					if r.WarnMsg != "" {
						fmt.Fprintf(os.Stderr, "    ⚠ %s\n", r.WarnMsg)
					}
				}
			}

			if hasErr {
				return fmt.Errorf("some engines failed to update")
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&all, "all", false, "Check and update all engines")
	addManifestFlags(cmd, &manifestURL, &offline, &allowUnpinnedRemote)
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output update checks as JSON (no downloads)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Check for updates without downloading")
	cmd.Flags().BoolVar(&allowUnverified, "allow-unverified", false, "Install binaries whose manifest entry has no SHA-256 (UNSAFE: integrity cannot be verified)")

	return cmd
}

// addManifestFlags registers the flags that select the engine manifest on
// `engines install` and `engines update`.
func addManifestFlags(cmd *cobra.Command, manifestURL *string, offline, allowUnpinnedRemote *bool) {
	cmd.Flags().StringVar(manifestURL, "manifest-url", "",
		"Opt in to a remote engine manifest at this HTTPS URL (default: the manifest embedded in this binary). "+
			"The remote manifest is validated against the embedded pins")
	cmd.Flags().BoolVar(offline, "offline", false, "Use embedded manifest only (no remote fetch, no downloads)")
	cmd.Flags().BoolVar(allowUnpinnedRemote, "allow-unpinned-remote", false,
		"With --manifest-url: accept engines, versions and platforms that the embedded manifest does not pin "+
			"(UNSAFE: the remote manifest then supplies its own checksums)")
}

// loadEngineManifest returns the manifest `engines install`/`update` act on.
//
// The manifest embedded in the binary is the default and the trust root. A
// remote manifest is used only when manifestURL is set (and not --offline),
// and only after enginemgr has validated it against the embedded pins. A
// remote that cannot be fetched falls back to the embedded manifest with a
// notice on w; a remote that fails validation is a hard error.
func loadEngineManifest(ctx context.Context, w io.Writer, manifestURL string, offline, allowUnpinnedRemote bool) (*enginemgr.Manifest, error) {
	if allowUnpinnedRemote && manifestURL == "" {
		return nil, fmt.Errorf("--allow-unpinned-remote has no effect without --manifest-url")
	}
	var client *http.Client
	url := manifestURL
	if offline {
		url = ""
	} else if url != "" {
		client = enginemgr.SecureHTTPClient(30 * time.Second)
	}

	manifest, fallback, remoteErr, err := enginemgr.LoadManifestWithOptions(ctx, url, client,
		enginemgr.LoadOptions{AllowUnpinnedRemote: allowUnpinnedRemote})
	if err != nil {
		var ve *enginemgr.ManifestValidationError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("%w\n  The manifest at %s does not agree with the engine pins embedded in this binary; nothing was installed.\n  Omit --manifest-url to install from the embedded manifest", err, manifestURL)
		}
		return nil, fmt.Errorf("load manifest: %w", err)
	}
	if url != "" {
		switch {
		case fallback:
			msg := "Using embedded manifest (remote fetch failed)"
			if remoteErr != nil {
				msg += ": " + remoteErr.Error()
			}
			fmt.Fprintf(w, "%s.\n", msg)
		case allowUnpinnedRemote:
			fmt.Fprintf(w, "Warning: using remote manifest %s with --allow-unpinned-remote; entries not pinned in this binary are trusted as served.\n", url)
		default:
			fmt.Fprintf(w, "Using remote manifest %s (validated against embedded pins).\n", url)
		}
	}
	return manifest, nil
}

// allEngineNames returns the canonical Name() of every engine registered
// in orch — including engines whose binary isn't currently available. Used
// by validateEngineNames to give a "did-you-mean" set on --engine typos.
func allEngineNames(orch *orchestrator.Orchestrator) []string {
	all := orch.Engines()
	names := make([]string, 0, len(all))
	for _, e := range all {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

// engineNames returns a comma-separated list of engine names from the registry.
func engineNames(reg []enginemgr.EngineInfo) string {
	names := make([]string, len(reg))
	for i, e := range reg {
		names[i] = e.Name
	}
	return strings.Join(names, ", ")
}
