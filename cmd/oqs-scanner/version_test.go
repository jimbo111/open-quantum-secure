package main

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	const rev = "0123456789abcdef0123456789abcdef01234567"
	settings := func(kv ...string) []debug.BuildSetting {
		var out []debug.BuildSetting
		for i := 0; i+1 < len(kv); i += 2 {
			out = append(out, debug.BuildSetting{Key: kv[i], Value: kv[i+1]})
		}
		return out
	}

	cases := []struct {
		name    string
		ldflags string
		bi      *debug.BuildInfo
		want    string
	}{
		{"ldflags wins over everything", "9.9.9",
			&debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}, Settings: settings("vcs.revision", rev)}, "9.9.9"},
		{"ldflags without build info", "v2.0.0", nil, "v2.0.0"},
		{"ldflags is trimmed", "  1.0.0\n", nil, "1.0.0"},
		{"module version from go install", "",
			&debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}}, "v1.2.3"},
		{"module version beats vcs settings", "",
			&debug.BuildInfo{Main: debug.Module{Version: "v1.2.3"}, Settings: settings("vcs.revision", rev)}, "v1.2.3"},
		{"devel falls through to revision", "",
			&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: settings("vcs.revision", rev, "vcs.modified", "false")},
			"dev+0123456789ab"},
		{"empty module version uses revision", "",
			&debug.BuildInfo{Settings: settings("vcs", "git", "vcs.revision", rev)}, "dev+0123456789ab"},
		{"dirty tree is marked", "",
			&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: settings("vcs.revision", rev, "vcs.modified", "true")},
			"dev+0123456789ab-dirty"},
		{"short revision is kept whole", "",
			&debug.BuildInfo{Settings: settings("vcs.revision", "abc123")}, "dev+abc123"},
		{"modified without revision", "",
			&debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: settings("vcs.modified", "true")}, "dev"},
		{"no information", "", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "dev"},
		{"nil build info", "", nil, "dev"},
		{"whitespace-only ldflags is unset", "  ", nil, "dev"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveVersion(tc.ldflags, tc.bi); got != tc.want {
				t.Errorf("resolveVersion(%q) = %q, want %q", tc.ldflags, got, tc.want)
			}
		})
	}
}

// The package-level version is resolved before anything reads it, so no code
// path can report an empty version or the old hardcoded release number.
func TestVersion_ResolvedAtInit(t *testing.T) {
	if version == "" {
		t.Fatal("version is empty after init")
	}
	if version == "0.1.0" {
		t.Error("version is still the hardcoded 0.1.0")
	}
}
