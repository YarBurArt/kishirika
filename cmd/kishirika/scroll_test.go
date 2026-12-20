package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/YarBurArt/kishirika/internal/autocheck"
	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/intel"
	tea "github.com/charmbracelet/bubbletea"
)

func manyCVEs(n int) autocheck.Report {
	rep := autocheck.Report{Kernel: "6.8.0", PoCs: map[string][]intel.PoC{}}
	for i := range n {
		id := fmt.Sprintf("CVE-2024-%04d", i)
		rep.CVEs = append(rep.CVEs, intel.CVE{
			ID: id, Severity: check.High,
			ExploitRefs: []string{"https://github.com/x/" + id},
		})
		rep.PoCs[id] = []intel.PoC{{CVEID: id, Repo: "x/" + id, URL: "https://github.com/x/" + id}}
	}
	return rep
}

func TestTUIClickKeepsViewport(t *testing.T) {
	m := loadedModel(t, deps{})
	m.tab = tabAuto
	m.autoRep = manyCVEs(60)
	m.autoDone = true
	for range 30 {
		next, _ := m.Update(keyMsg("down"))
		m = asModel(next)
	}
	top := m.cveTop
	if top == 0 || m.cveSel != 30 {
		t.Fatalf("before click: top=%d sel=%d", top, m.cveSel)
	}
	y := m.autoRowTop() + 2
	next, _ := m.Update(tea.MouseMsg{X: 5, Y: y, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress})
	m = asModel(next)
	if m.cveSel != top+2 {
		t.Fatalf("click selected %d, want %d", m.cveSel, top+2)
	}
	if m.cveTop != top {
		t.Fatalf("click shifted viewport from %d to %d", top, m.cveTop)
	}
}

func TestTUIFilterClampsSelection(t *testing.T) {
	m := loadedModel(t, deps{})
	m.findSel = 1 // the low finding
	m = press(m, "3", "right", "right", "right", "right")
	if m.minSeverity() != check.Critical {
		t.Fatalf("severity = %q", m.minSeverity())
	}
	if m.findSel != 0 {
		t.Fatalf("stale selection after filter: findSel = %d", m.findSel)
	}
	m = press(m, "1")
	if !strings.Contains(m.View(), "▸") {
		t.Fatalf("no highlighted row after filter:\n%s", m.View())
	}
}

func TestTUIGoToEndScrollsToLast(t *testing.T) {
	m := loadedModel(t, deps{})
	m.tab = tabAuto
	m.autoRep = manyCVEs(60)
	m.autoDone = true
	m = press(m, "G")
	if m.cveSel != 59 || m.cveTop != 60-m.pageLines() {
		t.Fatalf("G: sel=%d top=%d", m.cveSel, m.cveTop)
	}
	if !strings.Contains(m.View(), "CVE-2024-0059") {
		t.Fatalf("last CVE not visible:\n%s", m.View())
	}
	m = press(m, "g")
	if m.cveSel != 0 || m.cveTop != 0 {
		t.Fatalf("g: sel=%d top=%d", m.cveSel, m.cveTop)
	}
}

func TestTUIResizeKeepsSelectionVisible(t *testing.T) {
	m := loadedModel(t, deps{})
	m.tab = tabAuto
	m.autoRep = manyCVEs(60)
	m.autoDone = true
	for range 50 {
		next, _ := m.Update(keyMsg("down"))
		m = asModel(next)
	}
	// Shrink the window: pageLines drops from 18 to 5.
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 21})
	m = asModel(next)
	page := m.pageLines()
	if m.cveSel < m.cveTop || m.cveSel >= m.cveTop+page {
		t.Fatalf("selection off screen after resize: sel=%d top=%d page=%d", m.cveSel, m.cveTop, page)
	}
	if !strings.Contains(m.View(), "▸") {
		t.Fatalf("no highlight after resize:\n%s", m.View())
	}
}
