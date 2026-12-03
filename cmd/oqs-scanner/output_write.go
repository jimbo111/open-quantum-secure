// output_write.go writes scan results to stdout/file in the requested format.

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/jimbo111/open-quantum-secure/pkg/cbomutil"
	"github.com/jimbo111/open-quantum-secure/pkg/output"
)

// writeOutput writes the scan result in the specified format to the given destination.
// When signCBOM is true and format is "cbom"/"cyclonedx", the CBOM is wrapped in a
// SignedCBOM envelope signed with an ephemeral Ed25519 key (an integrity checksum
// only — see writeSignedCBOM).
//
// File output is atomic: the report is rendered into a temporary file in the
// destination directory, fsynced and renamed over outputFile. A failed render
// (template error, disk full) leaves any previous report untouched and no
// partial file behind for CI to upload.
func writeOutput(_ *cobra.Command, format, outputFile string, scanResult output.ScanResult, signCBOM bool) error {
	// Validate format before touching the filesystem.
	if _, ok := output.LookupWriter(format); !ok {
		return fmt.Errorf("unknown format: %s (supported: %v)", format, output.SupportedFormats())
	}

	render := func(w io.Writer) error {
		if signCBOM && (format == "cbom" || format == "cyclonedx") {
			return writeSignedCBOM(w, scanResult)
		}
		return output.WriteFormat(format, w, scanResult)
	}

	if outputFile == "" {
		return render(os.Stdout)
	}
	return writeFileAtomic(outputFile, render)
}

// writeFileAtomic renders into a temporary file next to path, then fsyncs,
// closes and renames it onto path. On any error the temporary file is
// removed and path is left as it was. The new file keeps the mode of the
// file it replaces, or 0644 when path did not exist.
func writeFileAtomic(path string, render func(io.Writer) error) (err error) {
	// Replace the file a symlink points to, not the link itself.
	if resolved, evalErr := filepath.EvalSymlinks(path); evalErr == nil {
		path = resolved
	}
	mode := os.FileMode(0o644)
	if fi, statErr := os.Stat(path); statErr == nil {
		if !fi.Mode().IsRegular() {
			// Devices and pipes (/dev/stdout, a FIFO) cannot be renamed
			// over; write to them directly.
			return writeFileDirect(path, render)
		}
		mode = fi.Mode().Perm()
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".oqs-*.tmp")
	if err != nil {
		return fmt.Errorf("create output file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err = render(tmp); err != nil {
		return err
	}
	// fsync THEN close THEN rename: without Sync the most recent buffered
	// writes can be lost on power failure even after the rename is durable.
	if err = tmp.Sync(); err != nil {
		return fmt.Errorf("sync output file: %w", err)
	}
	if err = tmp.Chmod(mode); err != nil {
		return fmt.Errorf("set output file mode: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("close output file: %w", err)
	}
	if err = os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("write output file: %w", err)
	}
	return nil
}

// writeFileDirect writes to a non-regular file such as a device or pipe.
func writeFileDirect(path string, render func(io.Writer) error) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open output file: %w", err)
	}
	if err := render(f); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close output file: %w", err)
	}
	return nil
}

// writeSignedCBOM generates an ephemeral Ed25519 key pair, signs the CBOM, and
// writes the SignedCBOM JSON envelope to w.
//
// The private key is discarded and the public key is embedded in the
// envelope, so anyone can alter the CBOM and re-sign it with their own key.
// The envelope therefore proves only that the CBOM was not corrupted after
// it was written (an integrity checksum); it proves nothing about who
// produced it.
func writeSignedCBOM(w io.Writer, scanResult output.ScanResult) error {
	// Render the raw CBOM into a buffer first.
	var buf bytes.Buffer
	if err := output.WriteCBOM(&buf, scanResult); err != nil {
		return fmt.Errorf("generate CBOM for signing: %w", err)
	}

	// Generate a fresh ephemeral key pair for this scan.
	_, priv, err := cbomutil.GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("generate signing key: %w", err)
	}

	// Sign the CBOM bytes.
	envelope, err := cbomutil.Sign(buf.Bytes(), priv)
	if err != nil {
		return fmt.Errorf("sign CBOM: %w", err)
	}

	// Write the SignedCBOM envelope as indented JSON.
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(envelope); err != nil {
		return fmt.Errorf("encode signed CBOM: %w", err)
	}

	fmt.Fprintf(os.Stderr, "CBOM wrapped with an ephemeral Ed25519 signature: integrity checksum only (no provenance). Public key: %s\n", envelope.PublicKey)
	return nil
}
