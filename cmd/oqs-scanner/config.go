// config.go implements the `config` subcommand family and shared config fallbacks.

package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/jimbo111/open-quantum-secure/pkg/config"
)

// applyCommonConfigFallbacks applies config-file defaults for flags shared between
// scanCmd and diffCmd. It only applies a default if the flag was not explicitly set.
func applyCommonConfigFallbacks(cmd *cobra.Command, cfg config.Config,
	format *string, timeout *int, maxFileMB *int, engineNames *[]string,
	excludePatterns *[]string, failOn *string,
) {
	if !cmd.Flags().Changed("format") && cfg.Output.Format != "" {
		*format = cfg.Output.Format
	}
	if !cmd.Flags().Changed("timeout") && cfg.Scan.Timeout != 0 {
		*timeout = cfg.Scan.Timeout
	}
	if !cmd.Flags().Changed("max-file-mb") && cfg.Scan.MaxFileMB != 0 {
		*maxFileMB = cfg.Scan.MaxFileMB
	}
	if !cmd.Flags().Changed("engine") && len(cfg.Scan.Engines) > 0 {
		*engineNames = cfg.Scan.Engines
	}
	if !cmd.Flags().Changed("exclude") && len(cfg.Scan.Exclude) > 0 {
		*excludePatterns = cfg.Scan.Exclude
	}
	if !cmd.Flags().Changed("fail-on") && cfg.Policy.FailOn != "" {
		*failOn = cfg.Policy.FailOn
	}
}

func configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Manage scanner configuration",
	}
	cmd.AddCommand(configShowCmd())
	cmd.AddCommand(configSetCmd())
	cmd.AddCommand(configInitCmd())
	return cmd
}

func configShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show the resolved configuration",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(".")
			if err != nil {
				return fmt.Errorf("load config: %w", err)
			}
			// YAML with the same keys the config files use, so the output
			// can be pasted back into .oqs-scanner.yaml.
			data, err := yaml.Marshal(cfg)
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(data)
			return err
		},
	}
}

func configSetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "set <key> <value>",
		Short: "Set a global configuration value in ~/.oqs/config.yaml",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			key, value := args[0], args[1]

			if err := config.EnsureConfigDir(); err != nil {
				return fmt.Errorf("create config dir: %w", err)
			}

			// Load existing global config.
			cfg, err := config.LoadGlobal()
			if err != nil {
				return fmt.Errorf("load global config: %w", err)
			}

			// Set the value based on key.
			switch key {
			case "endpoint":
				cfg.Endpoint = value
			case "caCert", "ca-cert":
				cfg.CACert = value
			case "format":
				cfg.Output.Format = value
			default:
				return fmt.Errorf("unknown config key: %q (supported: endpoint, ca-cert, format)", key)
			}

			// Write back as YAML.
			data, err := yaml.Marshal(cfg)
			if err != nil {
				return err
			}

			path := config.GlobalConfigPath()
			dir := filepath.Dir(path)
			tmp, err := os.CreateTemp(dir, ".config-*.tmp")
			if err != nil {
				return fmt.Errorf("write config: %w", err)
			}
			tmpPath := tmp.Name()
			defer func() {
				if tmpPath != "" {
					os.Remove(tmpPath)
				}
			}()
			if err := tmp.Chmod(0600); err != nil {
				tmp.Close()
				return fmt.Errorf("write config: %w", err)
			}
			if _, err := tmp.Write(data); err != nil {
				tmp.Close()
				return fmt.Errorf("write config: %w", err)
			}
			if err := tmp.Sync(); err != nil {
				tmp.Close()
				return fmt.Errorf("write config: %w", err)
			}
			if err := tmp.Close(); err != nil {
				return fmt.Errorf("write config: %w", err)
			}
			// Symlink guard: reject symlinks at destination to prevent symlink-following.
			if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("config path is a symlink (possible attack): %s", path)
			}
			if err := os.Rename(tmpPath, path); err != nil {
				return fmt.Errorf("write config: %w", err)
			}
			tmpPath = "" // prevent defer cleanup

			fmt.Fprintf(os.Stderr, "Set %s = %s in %s\n", key, value, path)
			return nil
		},
	}
}

func configInitCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create a .oqs-scanner.yaml config file in the current directory",
		RunE: func(cmd *cobra.Command, args []string) error {
			path := ".oqs-scanner.yaml"
			if _, err := os.Stat(path); err == nil {
				return fmt.Errorf("%s already exists", path)
			}

			if err := os.WriteFile(path, []byte(configInitTemplate), 0644); err != nil {
				return fmt.Errorf("write config: %w", err)
			}

			fmt.Fprintf(os.Stderr, "Created %s with defaults.\n", path)
			return nil
		},
	}
}

// configInitTemplate is the file `config init` writes. Every key in it,
// commented out or not, is one the config loader accepts: lines starting
// with "# " are examples that become valid YAML when the "# " is removed,
// and lines starting with "##" are prose.
const configInitTemplate = `## OQS Scanner configuration (.oqs-scanner.yaml)
## Command-line flags override these values. Uncomment a line to enable it.

scan:
  timeout: 300            ## seconds for the whole scan; 0 = no limit (--timeout)
  # maxFileMB: 50         ## skip files larger than this (--max-file-mb)
  # engines:              ## default: every available engine (--engine)
  #   - astgrep
  #   - config-scanner
  # exclude:              ## glob patterns left out of the scan (--exclude)
  #   - "vendor/**"
  #   - "node_modules/**"
  #   - "**/testdata/**"
  #   - "**/*_test.go"
  # scanType: source      ## source, binary or all (--scan-type)

output:
  format: table           ## table, json, sarif, cbom, html, csv, ... (--format)

policy:
  # failOn: high          ## exit 1 on findings at or above: critical, high, medium, low (--fail-on)
  # minAgility: 50        ## exit 1 when the crypto-agility score is below this; 0 = off (--min-agility)
  # minQRS: 40            ## exit 1 when the Quantum Readiness Score is below this; 0 = off
  # maxQuantumVulnerable: 0   ## exit 1 when more quantum-vulnerable findings than this
  # requirePQC: true      ## exit 1 unless at least one PQC or hybrid algorithm is found
  # blockedAlgorithms:    ## exit 1 when any of these is found; globs allowed
  #   - "MD5"
  #   - "SHA-1"
  #   - "RSA*"
  # allowedAlgorithms:    ## exit 1 when anything else is found
  #   - "ML-KEM-*"
  #   - "AES-256-GCM"

upload:
  # autoUpload: true      ## upload the CBOM after each scan
  # project: my-service   ## default: inferred from the git remote

## Not configurable here, pass as flags:
##   --compliance cnsa-2.0,bsi-tr-02102   compliance frameworks to enforce
##   --sector finance                     data shelf-life preset for HNDL risk
##   --data-lifetime-years 30             explicit data retention period
`
