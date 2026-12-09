package enginemgr

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// The manifest embedded in the binary is the trust root for engine downloads:
// it was reviewed and shipped with the release, so its (url, sha256) pins are
// as trustworthy as the binary itself. A remote manifest is fetched over the
// network at run time and controls both the download URL and the checksum the
// download is verified against, so on its own it proves nothing. Every remote
// manifest is therefore checked against the embedded one before use.

// Reasons a remote manifest is rejected. Match with errors.Is.
var (
	// ErrManifestPinMismatch: the remote manifest lists a different SHA-256
	// than the embedded manifest for the same engine, version and platform.
	ErrManifestPinMismatch = errors.New("checksum differs from the pinned value")
	// ErrManifestRollback: the remote manifest lists an older engine version
	// than the embedded manifest.
	ErrManifestRollback = errors.New("version rollback")
	// ErrManifestUnpinned: the remote manifest lists an engine, version or
	// platform that the embedded manifest does not pin.
	ErrManifestUnpinned = errors.New("not pinned in the embedded manifest")
	// ErrManifestBadVersion: a version could not be compared.
	ErrManifestBadVersion = errors.New("version cannot be compared")
)

// ManifestValidationError reports why a remote manifest was rejected. It
// names the engine (and platform, when the problem is platform-specific) so
// the message is actionable.
type ManifestValidationError struct {
	Engine   string
	Platform string // empty when the problem concerns the whole engine
	Detail   string
	Err      error // one of the ErrManifest* sentinels
}

func (e *ManifestValidationError) Error() string {
	subject := e.Engine
	if e.Platform != "" {
		subject += " (" + e.Platform + ")"
	}
	return fmt.Sprintf("remote manifest rejected: engine %s: %s", subject, e.Detail)
}

func (e *ManifestValidationError) Unwrap() error { return e.Err }

// ValidateRemoteManifest checks remote against the embedded (trusted)
// manifest. For every engine in remote:
//
//   - a version lower than the embedded one is a rollback and always rejected;
//   - at the embedded version, each platform that the embedded manifest pins
//     must carry exactly the pinned SHA-256;
//   - an engine, a newer version, or a platform that the embedded manifest
//     does not pin is rejected unless allowUnpinned is set.
//
// allowUnpinned never relaxes the rollback or pin-mismatch checks. Engines are
// checked in name order so the reported error is deterministic.
func ValidateRemoteManifest(remote, embedded *Manifest, allowUnpinned bool) error {
	if remote == nil {
		return errors.New("remote manifest rejected: manifest is nil")
	}
	if embedded == nil {
		return errors.New("remote manifest rejected: no embedded manifest to validate against")
	}

	names := make([]string, 0, len(remote.Engines))
	for name := range remote.Engines {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if err := validateRemoteEngine(name, remote.Engines[name], embedded, allowUnpinned); err != nil {
			return err
		}
	}
	return nil
}

func validateRemoteEngine(name string, re ManifestEngine, embedded *Manifest, allowUnpinned bool) error {
	ee, ok := embedded.Engines[name]
	if !ok {
		if allowUnpinned {
			return nil
		}
		return &ManifestValidationError{
			Engine: name,
			Detail: "engine is not pinned in the manifest embedded in this binary (pass --allow-unpinned-remote to trust the remote manifest for it)",
			Err:    ErrManifestUnpinned,
		}
	}

	cmp, comparable := compareVersions(re.Version, ee.Version)
	if !comparable {
		return &ManifestValidationError{
			Engine: name,
			Detail: fmt.Sprintf("remote version %q cannot be compared with the embedded version %q", re.Version, ee.Version),
			Err:    ErrManifestBadVersion,
		}
	}
	switch {
	case cmp < 0:
		return &ManifestValidationError{
			Engine: name,
			Detail: fmt.Sprintf("remote version %s is older than the embedded version %s (rollback)", re.Version, ee.Version),
			Err:    ErrManifestRollback,
		}
	case cmp > 0:
		if allowUnpinned {
			return nil
		}
		return &ManifestValidationError{
			Engine: name,
			Detail: fmt.Sprintf("remote version %s is newer than the embedded version %s and is not pinned in this binary (upgrade oqs-scanner, or pass --allow-unpinned-remote to trust the remote manifest for it)", re.Version, ee.Version),
			Err:    ErrManifestUnpinned,
		}
	}

	// Same version: every platform the embedded manifest pins must match.
	plats := make([]string, 0, len(re.Platforms))
	for plat := range re.Platforms {
		plats = append(plats, plat)
	}
	sort.Strings(plats)

	for _, plat := range plats {
		rp := re.Platforms[plat]
		ep, pinned := ee.Platforms[plat]
		if !pinned || !isRealSHA256(ep.SHA256) {
			if allowUnpinned {
				continue
			}
			return &ManifestValidationError{
				Engine:   name,
				Platform: plat,
				Detail:   fmt.Sprintf("version %s has no pinned checksum for this platform in the manifest embedded in this binary (pass --allow-unpinned-remote to trust the remote manifest for it)", re.Version),
				Err:      ErrManifestUnpinned,
			}
		}
		if !strings.EqualFold(strings.TrimSpace(rp.SHA256), ep.SHA256) {
			return &ManifestValidationError{
				Engine:   name,
				Platform: plat,
				Detail:   fmt.Sprintf("sha256 %q for version %s does not match the pinned sha256 %q", rp.SHA256, re.Version, ep.SHA256),
				Err:      ErrManifestPinMismatch,
			}
		}
	}
	return nil
}

// isRealSHA256 reports whether s is an actual pin rather than an empty or
// placeholder value.
func isRealSHA256(s string) bool {
	return s != "" && s != PlaceholderSHA256
}

// compareVersions compares two dotted-numeric versions ("1.2.3", "v0.38.0",
// "1.21"). It returns -1, 0 or +1 as a is lower than, equal to or higher than
// b; missing trailing components count as zero, so "1.2" equals "1.2.0". A
// leading "v" is ignored. ok is false when either version has a non-numeric
// component, except that byte-identical versions always compare equal.
func compareVersions(a, b string) (cmp int, ok bool) {
	a = strings.TrimPrefix(strings.TrimSpace(a), "v")
	b = strings.TrimPrefix(strings.TrimSpace(b), "v")
	if a == b {
		return 0, true
	}
	pa, okA := parseDottedVersion(a)
	pb, okB := parseDottedVersion(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y uint64
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		switch {
		case x < y:
			return -1, true
		case x > y:
			return 1, true
		}
	}
	return 0, true
}

func parseDottedVersion(s string) ([]uint64, bool) {
	if s == "" {
		return nil, false
	}
	parts := strings.Split(s, ".")
	out := make([]uint64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}
