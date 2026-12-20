package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/YarBurArt/kishirika/internal/check"
)

func TestHiddenCountAndTextFilter(t *testing.T) {
	res := check.Result{Families: []check.Family{
		{Name: "sysctl", Ran: true, Findings: []check.Finding{
			{Family: "sysctl", Key: "a", Status: check.Fail, Severity: check.Low},
			{Family: "sysctl", Key: "b", Status: check.Fail, Severity: check.Critical},
		}},
		{Name: "selinux", Ran: true, Findings: []check.Finding{
			{Family: "selinux", Key: "c", Status: check.Fail, Severity: check.Critical},
		}},
	}}
	opt := Options{ToolVersion: "0.1.0", MinSeverity: check.High, Families: []string{"sysctl"}}
	if got := HiddenCount(res, opt); got != 2 {
		t.Fatalf("hidden = %d, want 2 (low sysctl + filtered selinux family)", got)
	}
	_, info, _ := benchInput()
	var buf bytes.Buffer
	if err := Text(&buf, res, info, opt); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "sysctl") || !strings.Contains(out, "b") {
		t.Fatalf("text missing visible sysctl critical:\n%s", out)
	}
	if strings.Contains(out, "\nselinux\n") {
		t.Fatalf("text should hide selinux family section:\n%s", out)
	}
	// JSON is never filtered.
	buf.Reset()
	if err := JSON(&buf, res, info, opt); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"key": "c"`) {
		t.Fatalf("json must contain all checks:\n%s", buf.String())
	}
}
