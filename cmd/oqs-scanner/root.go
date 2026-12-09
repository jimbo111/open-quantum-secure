// root.go builds the top-level Cobra command tree.

package main

import (
	"strings"

	"github.com/spf13/cobra"
)

func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "oqs-scanner",
		Short:         "Post-Quantum Cryptography scanner — detect crypto usage across codebases",
		SilenceErrors: true, // we handle errors in main()
		SilenceUsage:  true, // don't print usage on RunE errors
		// Setting Version makes Cobra add the --version flag.
		Version: strings.TrimPrefix(version, "v"),
	}
	root.SetVersionTemplate("oqs-scanner v{{.Version}}\n")

	root.PersistentFlags().StringVar(&enginesDirFlag, "engines-dir", "",
		"Directory holding engine binaries (ast-grep, semgrep, ...) and optional rule packs. "+
			"Also settable via "+enginesDirEnv+". Must be outside the scanned path; "+
			"the working directory is never searched implicitly.")

	root.AddCommand(scanCmd())
	root.AddCommand(diffCmd())
	root.AddCommand(checkCmd())
	root.AddCommand(inventoryCmd())
	root.AddCommand(versionCmd())
	root.AddCommand(enginesCmd())
	root.AddCommand(loginCmd())
	root.AddCommand(logoutCmd())
	root.AddCommand(whoamiCmd())
	root.AddCommand(uploadCmd())
	root.AddCommand(historyCmd())
	root.AddCommand(trendsCmd())
	root.AddCommand(apikeyCmd())
	root.AddCommand(configCmd())
	root.AddCommand(complianceReportCmd())
	root.AddCommand(dashboardCmd())

	return root
}
