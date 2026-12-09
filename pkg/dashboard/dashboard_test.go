package dashboard

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func dashboardHTML(t *testing.T) string {
	t.Helper()
	data, err := staticFS.ReadFile("templates/dashboard.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// tokenBlock returns the shared design-token CSS between its markers.
func tokenBlock(t *testing.T, name, s string) string {
	t.Helper()
	const start, end = "/* oqs-tokens:start", "/* oqs-tokens:end */"
	i, j := strings.Index(s, start), strings.Index(s, end)
	if i < 0 || j < i {
		t.Fatalf("%s: token block markers not found", name)
	}
	return s[i : j+len(end)]
}

func TestDashboard_NoDecorativeEffects(t *testing.T) {
	html := dashboardHTML(t)
	for _, banned := range []string{
		"gradient", "drop-shadow", "box-shadow", "text-shadow", "backdrop-filter",
		"::before", "@keyframes", "animation", "glow",
	} {
		if strings.Contains(strings.ToLower(html), banned) {
			t.Errorf("dashboard must not use %q", banned)
		}
	}
	// The chart is a flat 1px line with no area fill.
	if !strings.Contains(html, ".c-line{fill:none;stroke:var(--text);stroke-width:1}") {
		t.Error("the trend line must be a flat 1px stroke")
	}
	if strings.Contains(html, "c-area") || strings.Contains(html, "areaD") {
		t.Error("the trend chart must not draw an area fill")
	}
}

func TestDashboard_NoEmoji(t *testing.T) {
	html := dashboardHTML(t)
	for _, r := range html {
		switch {
		case r >= 0x1F000 && r <= 0x1FAFF, r >= 0x2600 && r <= 0x27BF, r == 0xFE0F, r == 0x200D,
			r >= 0x2B00 && r <= 0x2BFF, r >= 0x25A0 && r <= 0x25FF:
			t.Errorf("dashboard contains the symbol/emoji code point U+%04X", r)
		}
	}
	// Emoji written as JS escapes or HTML entities.
	for _, re := range []string{`\\u26[0-9A-Fa-f]{2}`, `\\u27[0-9A-Fa-f]{2}`, `\\uD83[C-Ec-e]`, `\\uFE0F`, `&#x1F[0-9A-Fa-f]{3};`, `&#x2[67][0-9A-Fa-f]{2};`} {
		if m := regexp.MustCompile(re).FindString(html); m != "" {
			t.Errorf("dashboard contains an escaped emoji %q", m)
		}
	}
	for _, want := range []string{">Export CSV<", ">Download JSON<"} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard missing the text button %q", want)
		}
	}
}

func TestDashboard_NoInventedComplianceVerdict(t *testing.T) {
	html := dashboardHTML(t)
	for _, banned := range []string{"Likely Compliant", "At Risk", "qrs>=70", "ML-KEM-1024 key exchange", "CNSA 2.0 Compliance"} {
		if strings.Contains(html, banned) {
			t.Errorf("dashboard still carries the heuristic compliance panel (%q)", banned)
		}
	}
	for _, want := range []string{
		"No compliance framework result is stored for this scan. Run <code>'+COMPLIANCE_CMD+'</code>.",
		`COMPLIANCE_CMD="oqs-scanner scan --compliance us-eo-14412,nsa-pqc-immediate-actions"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard missing the neutral compliance note (%q)", want)
		}
	}
}

func TestDashboard_Deadlines(t *testing.T) {
	html := dashboardHTML(t)
	for _, want := range []string{`EO_KEY_ESTABLISHMENT="2030-12-31"`, `EO_SIGNATURES="2031-12-31"`, "(EO 14412)"} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard missing %q", want)
		}
	}
	for _, banned := range []string{"2030-01-01", "Deadline 2035", "Must migrate by 2030"} {
		if strings.Contains(html, banned) {
			t.Errorf("dashboard still shows the old deadline text %q", banned)
		}
	}
}

func TestDashboard_SingleEmptyState(t *testing.T) {
	html := dashboardHTML(t)
	for _, banned := range []string{"No project selected", "Select a project", "Choose a project from the sidebar"} {
		if strings.Contains(html, banned) {
			t.Errorf("dashboard still has the contradictory empty state %q", banned)
		}
	}
	for _, want := range []string{"No scan history yet", "<pre>oqs-scanner scan --path .</pre>", "body.no-projects #sidebar,body.no-projects #topbar{display:none}"} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard empty state missing %q", want)
		}
	}
}

func TestDashboard_SchemesAndTokens(t *testing.T) {
	html := dashboardHTML(t)
	if !strings.Contains(html, "@media (prefers-color-scheme:dark)") {
		t.Error("dashboard must follow prefers-color-scheme")
	}
	for _, want := range []string{"--bg:#f7f7f8", "--surface:#ffffff", "--accent:#2563eb", "--bg:#111113", "--accent:#60a5fa", "--critical:#b91c1c", "--radius:6px"} {
		if !strings.Contains(html, want) {
			t.Errorf("dashboard token set missing %q", want)
		}
	}
	// No label below 12px.
	for _, m := range regexp.MustCompile(`font-size:\s*([0-9.]+)px`).FindAllStringSubmatch(html, -1) {
		var px float64
		if _, err := fmt.Sscanf(m[1], "%g", &px); err != nil || px < 12 {
			t.Errorf("font size %spx is below the 12px minimum", m[1])
		}
	}

	// The report and the dashboard embed the same token block.
	report, err := os.ReadFile(filepath.Join("..", "output", "templates", "report.html.tmpl"))
	if err != nil {
		t.Fatal(err)
	}
	if a, b := tokenBlock(t, "dashboard", html), tokenBlock(t, "report", string(report)); a != b {
		t.Errorf("the design tokens of the report and the dashboard have drifted apart:\n--- dashboard\n%s\n--- report\n%s", a, b)
	}
}

func TestDashboard_ServesPageAndEmptyProjectList(t *testing.T) {
	srv := httptest.NewServer(buildMux(filepath.Join(t.TempDir(), "history")))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<title>OQS Scanner dashboard</title>") {
		t.Errorf("GET / = %d, body starts %q", resp.StatusCode, string(body[:min(len(body), 80)]))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q", ct)
	}

	// No history directory: an empty list, which the page turns into its
	// single empty state.
	resp, err = http.Get(srv.URL + "/api/projects")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var projects []projectSummary
	if err := json.NewDecoder(resp.Body).Decode(&projects); err != nil {
		t.Fatal(err)
	}
	if len(projects) != 0 {
		t.Errorf("want no projects, got %v", projects)
	}
}
