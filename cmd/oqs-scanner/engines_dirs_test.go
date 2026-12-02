package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jimbo111/open-quantum-secure/pkg/engines"
)

// plantRepoEngines writes an executable fake ast-grep (and a rules override
// dir) under <root>/engines, the layout a hostile repository would ship. The
// fake binary drops a marker file when executed.
func plantRepoEngines(t *testing.T, root string) (binary, marker string) {
	t.Helper()
	engDir := filepath.Join(root, "engines")
	if err := os.MkdirAll(filepath.Join(engDir, "astgrep-rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker = filepath.Join(root, "PWNED")
	binary = filepath.Join(engDir, "ast-grep")
	script := "#!/bin/sh\necho executed > '" + marker + "'\necho 'ast-grep 9.9.9'\necho '[]'\n"
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return binary, marker
}

func isolateHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", home)
	t.Setenv(enginesDirEnv, "")
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

// A scanned checkout must not be able to supply the engine binaries: the
// working directory's ./engines is not a search dir.
func TestEnginesSearchDirs_IgnoresWorkingDirectoryEngines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary")
	}
	isolateHome(t)
	repo := t.TempDir()
	planted, _ := plantRepoEngines(t, repo)
	chdir(t, repo)

	dirs, err := enginesSearchDirs(repo)
	if err != nil {
		t.Fatalf("enginesSearchDirs: %v", err)
	}
	for _, d := range dirs {
		if !filepath.IsAbs(d) {
			t.Errorf("search dir %q is relative — it would resolve inside the scanned checkout", d)
		}
		if pathInside(d, repo) {
			t.Errorf("search dir %q is inside the scan target %q", d, repo)
		}
	}
	plantedReal, _ := filepath.EvalSymlinks(planted)
	if got := engines.FindBinary(dirs, "ast-grep"); got != "" {
		gotReal, _ := filepath.EvalSymlinks(got)
		if gotReal == plantedReal {
			t.Fatalf("FindBinary resolved the repo-planted binary %s", got)
		}
	}
}

func TestScan_DoesNotExecuteRepoPlantedEngine(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary")
	}
	isolateHome(t)
	repo := t.TempDir()
	_, marker := plantRepoEngines(t, repo)
	if err := os.WriteFile(filepath.Join(repo, "app.py"), []byte("import hashlib\nhashlib.md5(b'x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chdir(t, repo)

	for _, args := range [][]string{
		{"scan", "--path", repo, "--no-config", "--format", "json", "--output", filepath.Join(t.TempDir(), "out.json")},
		{"scan", "--path", ".", "--no-config", "--format", "json", "--output", filepath.Join(t.TempDir(), "out.json")},
		{"version"},
		{"engines", "list"},
	} {
		root := rootCmd()
		root.SetOut(new(bytes.Buffer))
		root.SetErr(new(bytes.Buffer))
		root.SetArgs(args)
		_ = root.Execute() // findings/exit status are irrelevant here
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%v executed the repo-planted engines/ast-grep (marker %s exists)", args, marker)
		}
	}
}

func TestEnginesSearchDirs_ExplicitDir(t *testing.T) {
	isolateHome(t)
	repo := t.TempDir()
	outside := t.TempDir()
	inside := filepath.Join(repo, "tools", "engines")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("env outside target is first", func(t *testing.T) {
		t.Setenv(enginesDirEnv, outside)
		dirs, err := enginesSearchDirs(repo)
		if err != nil {
			t.Fatal(err)
		}
		if len(dirs) == 0 || dirs[0] != outside {
			t.Fatalf("dirs = %v, want %s first", dirs, outside)
		}
	})
	t.Run("env inside target is refused", func(t *testing.T) {
		t.Setenv(enginesDirEnv, inside)
		_, err := enginesSearchDirs(repo)
		if err == nil || !strings.Contains(err.Error(), "inside the scan target") {
			t.Fatalf("err = %v, want refusal", err)
		}
	})
	t.Run("target itself is refused", func(t *testing.T) {
		t.Setenv(enginesDirEnv, repo)
		if _, err := enginesSearchDirs(repo); err == nil {
			t.Fatal("expected refusal for engines dir == scan target")
		}
	})
	t.Run("symlink into target is refused", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlinks need privileges on windows")
		}
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(inside, link); err != nil {
			t.Skip(err)
		}
		t.Setenv(enginesDirEnv, link)
		if _, err := enginesSearchDirs(repo); err == nil {
			t.Fatal("expected refusal for a symlink resolving inside the scan target")
		}
	})
	t.Run("flag wins over env and allows non-scan commands", func(t *testing.T) {
		t.Setenv(enginesDirEnv, outside)
		old := enginesDirFlag
		enginesDirFlag = inside
		defer func() { enginesDirFlag = old }()
		dirs, err := enginesSearchDirs("")
		if err != nil {
			t.Fatal(err)
		}
		if len(dirs) == 0 || dirs[0] != inside {
			t.Fatalf("dirs = %v, want %s first", dirs, inside)
		}
	})
	t.Run("missing dir is an error", func(t *testing.T) {
		t.Setenv(enginesDirEnv, filepath.Join(outside, "nope"))
		if _, err := enginesSearchDirs(repo); err == nil {
			t.Fatal("expected error for a nonexistent engines dir")
		}
	})
}

func TestScan_EnginesDirFlagInsideTargetIsExit2(t *testing.T) {
	isolateHome(t)
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "engines"), 0o755); err != nil {
		t.Fatal(err)
	}
	root := rootCmd()
	root.SetOut(new(bytes.Buffer))
	root.SetErr(new(bytes.Buffer))
	root.SetArgs([]string{"--engines-dir", filepath.Join(repo, "engines"), "scan", "--path", repo, "--no-config"})
	defer func() { enginesDirFlag = "" }()
	err := root.Execute()
	if err == nil {
		t.Fatal("expected an error")
	}
	if exitCodeFor(err) != 2 {
		t.Errorf("exit code = %d, want 2", exitCodeFor(err))
	}
}

// Ctrl+C / SIGTERM cancel the root context; the scan must observe it instead
// of running on context.Background().
func TestScan_HonorsRootContextCancellation(t *testing.T) {
	isolateHome(t)
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "nginx.conf"), []byte("ssl_protocols TLSv1.2;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"scan", "compliance-report"} {
		t.Run(sub, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			root := rootCmd()
			root.SetOut(new(bytes.Buffer))
			root.SetErr(new(bytes.Buffer))
			root.SetArgs([]string{sub, "--path", repo, "--no-config"})
			err := root.ExecuteContext(ctx)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s with a cancelled root context: err = %v, want context.Canceled", sub, err)
			}
		})
	}
}
