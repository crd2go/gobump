package internal

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseVulnReport(t *testing.T) {
	const (
		configLine   = `{"config":{"protocol_version":"1.0.0","handler":"govulncheck"}}`
		progressLine = `{"progress":{"message":"Scanning..."}}`
		stdlibLine   = `{"finding":{"osv":"GO-2023-1988","fixed_version":"go1.21.1","trace":[{"module":"stdlib","version":"go1.21.0","package":"net/http"}]}}`
		libLine      = `{"finding":{"osv":"GO-2023-2041","fixed_version":"v0.18.0","trace":[{"module":"golang.org/x/net","version":"v0.10.0","package":"golang.org/x/net/http2"}]}}`
		emptyTrace   = `{"finding":{"osv":"GO-2023-9999","fixed_version":"v1.0.0","trace":[]}}`
	)

	tests := []struct {
		name    string
		input   string
		want    []Finding
		wantErr bool
	}{
		{
			name:  "empty input",
			input: "",
			want:  nil,
		},
		{
			name:  "non-finding lines are ignored",
			input: configLine + "\n" + progressLine,
			want:  nil,
		},
		{
			name:  "stdlib finding",
			input: stdlibLine,
			want: []Finding{
				{OSV: "GO-2023-1988", FixedVersion: "go1.21.1", Module: "stdlib", Package: "net/http"},
			},
		},
		{
			name:  "library finding",
			input: libLine,
			want: []Finding{
				{OSV: "GO-2023-2041", FixedVersion: "v0.18.0", Module: "golang.org/x/net", Package: "golang.org/x/net/http2"},
			},
		},
		{
			name:  "mixed findings",
			input: stdlibLine + "\n" + libLine,
			want: []Finding{
				{OSV: "GO-2023-1988", FixedVersion: "go1.21.1", Module: "stdlib", Package: "net/http"},
				{OSV: "GO-2023-2041", FixedVersion: "v0.18.0", Module: "golang.org/x/net", Package: "golang.org/x/net/http2"},
			},
		},
		{
			name:  "finding with empty trace is skipped",
			input: emptyTrace,
			want:  nil,
		},
		{
			name:    "malformed JSON returns error",
			input:   "not-json",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseVulnReport(strings.NewReader(tc.input))
			if tc.wantErr {
				if err == nil {
					t.Fatal("want error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got.Findings) != len(tc.want) {
				t.Fatalf("findings = %v, want %v", got.Findings, tc.want)
			}
			for i, f := range got.Findings {
				w := tc.want[i]
				if f != w {
					t.Errorf("finding[%d] = %+v, want %+v", i, f, w)
				}
			}
		})
	}
}

func TestVulnReport_HasStdlib(t *testing.T) {
	tests := []struct {
		name     string
		findings []Finding
		want     bool
	}{
		{"no findings", nil, false},
		{"only stdlib", []Finding{{Module: "stdlib"}}, true},
		{"only library", []Finding{{Module: "golang.org/x/net"}}, false},
		{"mixed", []Finding{{Module: "golang.org/x/net"}, {Module: "stdlib"}}, true},
	}
	for _, tc := range tests {
		r := VulnReport{Findings: tc.findings}
		if got := r.HasStdlib(); got != tc.want {
			t.Errorf("%s: HasStdlib() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestVulnReport_LibFindings(t *testing.T) {
	tests := []struct {
		name     string
		findings []Finding
		want     map[string]string
	}{
		{
			name:     "empty",
			findings: nil,
			want:     map[string]string{},
		},
		{
			name:     "stdlib excluded",
			findings: []Finding{{Module: "stdlib", FixedVersion: "go1.21.1"}},
			want:     map[string]string{},
		},
		{
			name:     "single library",
			findings: []Finding{{Module: "golang.org/x/net", FixedVersion: "v0.18.0"}},
			want:     map[string]string{"golang.org/x/net": "v0.18.0"},
		},
		{
			name: "same module deduplicated — highest wins",
			findings: []Finding{
				{Module: "golang.org/x/net", FixedVersion: "v0.17.0"},
				{Module: "golang.org/x/net", FixedVersion: "v0.18.0"},
			},
			want: map[string]string{"golang.org/x/net": "v0.18.0"},
		},
		{
			name: "multiple modules",
			findings: []Finding{
				{Module: "golang.org/x/net", FixedVersion: "v0.18.0"},
				{Module: "github.com/foo/bar", FixedVersion: "v1.2.3"},
			},
			want: map[string]string{
				"golang.org/x/net":   "v0.18.0",
				"github.com/foo/bar": "v1.2.3",
			},
		},
		{
			name: "stdlib mixed with library — stdlib excluded",
			findings: []Finding{
				{Module: "stdlib", FixedVersion: "go1.21.1"},
				{Module: "golang.org/x/net", FixedVersion: "v0.18.0"},
			},
			want: map[string]string{"golang.org/x/net": "v0.18.0"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := VulnReport{Findings: tc.findings}
			got := r.LibFindings()
			if len(got) != len(tc.want) {
				t.Fatalf("LibFindings() = %v, want %v", got, tc.want)
			}
			for mod, ver := range tc.want {
				if got[mod] != ver {
					t.Errorf("LibFindings()[%q] = %q, want %q", mod, got[mod], ver)
				}
			}
		})
	}
}

func TestFinding_IsStdlib(t *testing.T) {
	tests := []struct {
		module string
		want   bool
	}{
		{"stdlib", true},
		{"golang.org/x/net", false},
		{"github.com/some/pkg", false},
		{"", false},
	}
	for _, tc := range tests {
		f := Finding{Module: tc.module}
		if got := f.IsStdlib(); got != tc.want {
			t.Errorf("Finding{Module:%q}.IsStdlib() = %v, want %v", tc.module, got, tc.want)
		}
	}
}

func TestGovulncheckCommand_ResolvesModuleTool(t *testing.T) {
	// The test cwd is internal/, so the repository module root is "..".
	got, err := govulncheckCommand("..")
	if err != nil {
		t.Fatalf("govulncheckCommand: %v", err)
	}
	if filepath.Base(got) != "govulncheck" {
		t.Errorf("basename = %q, want %q (full path %q)", filepath.Base(got), "govulncheck", got)
	}
}

func TestGovulncheckCommand_FallsBackToPath(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "govulncheck")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("PATH", dir)

	// A temp dir has no go.mod tool declaration, so the helper must fall back
	// to the test PATH and find the fake executable.
	got, err := govulncheckCommand(dir)
	if err != nil {
		t.Fatalf("govulncheckCommand: %v", err)
	}
	if filepath.Base(got) != "govulncheck" {
		t.Errorf("basename = %q, want %q (full path %q)", filepath.Base(got), "govulncheck", got)
	}
}

func TestDefaultCheckVulns_EmptyModuleTreatsNoPackagesAsEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/empty\n\ngo 1.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	marker := installFakeGovulncheckWithResult(t, `{"config":{"protocol_version":"1.0.0","handler":"govulncheck"}}`, "no packages matched the provided patterns", 2)

	report, err := defaultCheckVulns(dir)
	if err != nil {
		t.Fatalf("defaultCheckVulns: %v", err)
	}
	if len(report.Findings) != 0 {
		t.Errorf("Findings = %v, want empty", report.Findings)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("govulncheck marker stat: %v, want scanner to have run", err)
	}
}

func TestDefaultCheckVulns_NoPackagesDiagnosticWithFindingIsNotSuppressed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/withfinding\n\ngo 1.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout := `{"finding":{"osv":"GO-2023-2041","fixed_version":"v0.18.0","trace":[{"module":"golang.org/x/net","version":"v0.10.0","package":"golang.org/x/net/http2"}]}}`
	installFakeGovulncheckWithResult(t, stdout, "no packages matched the provided patterns", 2)

	report, err := defaultCheckVulns(dir)
	if err == nil {
		t.Fatal("defaultCheckVulns returned nil error, want exit-2 error")
	}
	want := Finding{OSV: "GO-2023-2041", FixedVersion: "v0.18.0", Module: "golang.org/x/net", Package: "golang.org/x/net/http2"}
	if len(report.Findings) != 1 || report.Findings[0] != want {
		t.Errorf("Findings = %v, want [%+v]", report.Findings, want)
	}
}

func TestDefaultCheckVulns_ModuleWithPackageRunsGovulncheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/withpackage\n\ngo 1.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	marker := installFakeGovulncheck(t)

	_, err := defaultCheckVulns(dir)
	if err != nil {
		t.Fatalf("defaultCheckVulns: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("govulncheck marker stat: %v, want scanner to have run", err)
	}
}

func TestDefaultCheckVulns_OtherExitTwoErrorIsNotSuppressed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/empty\n\ngo 1.20\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	marker := installFakeGovulncheckWithResult(t, `{"config":{"protocol_version":"1.0.0","handler":"govulncheck"}}`, "scanner failed", 2)

	readErr, writeErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStderr := os.Stderr
	os.Stderr = writeErr
	report, checkErr := defaultCheckVulns(dir)
	os.Stderr = oldStderr
	if closeErr := writeErr.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	forwarded, readErrValue := io.ReadAll(readErr)
	if closeErr := readErr.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if readErrValue != nil {
		t.Fatal(readErrValue)
	}
	if checkErr == nil {
		t.Fatal("defaultCheckVulns returned nil error, want scanner failure")
	}
	if len(report.Findings) != 0 {
		t.Errorf("Findings = %v, want empty", report.Findings)
	}
	if !strings.Contains(string(forwarded), "scanner failed") {
		t.Errorf("forwarded stderr = %q, want scanner diagnostic", forwarded)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("govulncheck marker stat: %v, want scanner to have run", err)
	}
}

func installFakeGovulncheck(t *testing.T) string {
	return installFakeGovulncheckWithResult(t, `{"config":{"protocol_version":"1.0.0","handler":"govulncheck"}}`, "", 0)
}

func installFakeGovulncheckWithResult(t *testing.T, stdout, stderr string, exitCode int) string {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "invoked")
	fake := filepath.Join(dir, "govulncheck")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf invoked > \"$GOVULNCHECK_MARKER\"\nprintf '%s\\n' \"$GOVULNCHECK_STDOUT\"\nprintf '%s\\n' \"$GOVULNCHECK_STDERR\" >&2\nexit \"$GOVULNCHECK_EXIT_CODE\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOVULNCHECK_MARKER", marker)
	t.Setenv("GOVULNCHECK_STDOUT", stdout)
	t.Setenv("GOVULNCHECK_STDERR", stderr)
	t.Setenv("GOVULNCHECK_EXIT_CODE", fmt.Sprint(exitCode))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return marker
}
