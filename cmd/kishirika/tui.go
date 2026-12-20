package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/YarBurArt/kishirika/internal/autocheck"
	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/check/selinux"
	"github.com/YarBurArt/kishirika/internal/check/sysctl"
	"github.com/YarBurArt/kishirika/internal/host"
	"github.com/YarBurArt/kishirika/internal/intel"
)

// The TUI uses the same checks and auto-check pipeline as the CLI, so filters
// and verdicts mean the same thing in both.

var (
	titleStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	tabActive     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("16")).Background(lipgloss.Color("255")).Padding(0, 1)
	tabInactive   = lipgloss.NewStyle().Foreground(lipgloss.Color("245")).Padding(0, 1)
	selectedStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
	accentStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	dimStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	secondStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	errStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	passStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("71"))
	failStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("203"))
	paneStyle     = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("238")).Padding(0, 1)
)

var (
	tabHardening = 0
	tabAuto      = 1
	tabFilters   = 2
	tabNames     = []string{"Hardening", "Auto-check", "Filters"}
	severities   = []check.Severity{check.Info, check.Low, check.Medium, check.High, check.Critical}
	spinner      = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
)

type hardDoneMsg struct {
	res  check.Result
	info host.Info
}

type autoDoneMsg struct {
	run uint64 // identifies the check that produced this result
	rep autocheck.Report
	err error
}

type tickMsg struct{}

type lineBuffer struct {
	mu    sync.Mutex
	lines []string
}

func (b *lineBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, line := range strings.Split(string(p), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			b.lines = append(b.lines, line)
		}
	}
	return len(p), nil
}

func (b *lineBuffer) snapshot() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]string, len(b.lines))
	copy(out, b.lines)
	return out
}

type tuiModel struct {
	linux *host.Linux
	d     deps
	ctx   context.Context
	stop  context.CancelFunc

	tab    int
	width  int
	height int
	frame  int

	info       host.Info
	infoLoaded bool

	hardRunning bool
	hardLoaded  bool
	result      check.Result
	findSel     int
	findTop     int // first visible finding row

	verbose    bool
	minSevIdx  int
	famSysctl  bool
	famSELinux bool

	filterSel int

	pocKernel     string // vng kernel and CVE lookup override from --poc-kernel
	autoRun       uint64 // increments on each (re)start to reject stale results
	autoRunning   bool
	autoDone      bool
	autoErr       string
	liveBuf       *lineBuffer
	liveLines     []string
	liveBack      int // lines scrolled back from the live tail; 0 follows it
	autoCancelled bool
	autoRep       autocheck.Report
	cveSel        int
	cveTop        int // first visible CVE row

	out    io.Writer // OSC 52 clipboard writes
	notice string    // transient status, cleared on the next key
}

func initialModel(linux *host.Linux, d deps) tuiModel {
	if linux == nil {
		linux = host.NewLinux()
	}
	ctx, stop := context.WithCancel(context.Background())
	return tuiModel{
		linux: linux, d: d, ctx: ctx, stop: stop,
		width: 110, height: 34,
		hardRunning: true,
		famSysctl:   true, famSELinux: true,
		pocKernel: d.kernel,
		liveBuf:   &lineBuffer{},
	}
}

func (m tuiModel) Init() tea.Cmd {
	return tea.Batch(m.hardeningCmd(), tickCmd())
}

func tickCmd() tea.Cmd {
	return tea.Tick(120*time.Millisecond, func(time.Time) tea.Msg { return tickMsg{} })
}

func (m tuiModel) hardeningCmd() tea.Cmd {
	linux := m.linux
	return func() tea.Msg {
		res, info := hardeningResult(linux, true, true)
		return hardDoneMsg{res: res, info: info}
	}
}

func (m tuiModel) autoCmd() tea.Cmd {
	linux, d, ctx, buf := m.linux, m.d, m.ctx, m.liveBuf
	minSev, run, override := severities[m.minSevIdx], m.autoRun, m.pocKernel
	return func() tea.Msg {
		info := linux.Info()
		kernel, base, ok := kernelFor(linux, info, override)
		if !ok {
			return autoDoneMsg{run: run, err: fmt.Errorf("cannot determine kernel version from %q", kernel)}
		}
		rep, err := autocheck.Run(ctx, autocheck.Options{
			Kernel: kernel, BaseVersion: base, BuildDate: buildDateFor(override, info.BuildDate),
			Linux: linux, Intel: d.intelClient(), Search: d.search,
			RunPoc: autocheck.PocRunner(d.pocRun), Progress: buf, MinSeverity: minSev,
			PocKernel: override,
		})
		return autoDoneMsg{run: run, rep: rep, err: err}
	}
}

func (m tuiModel) minSeverity() check.Severity { return severities[m.minSevIdx] }

func (m tuiModel) visibleFindings() []check.Finding {
	var out []check.Finding
	for _, f := range m.result.Findings() {
		if f.Family == sysctl.Family && !m.famSysctl {
			continue
		}
		if f.Family == selinux.Family && !m.famSELinux {
			continue
		}
		if f.Severity.Rank() < m.minSeverity().Rank() {
			continue
		}
		if !m.verbose && f.Status != check.Fail {
			continue
		}
		out = append(out, f)
	}
	return out
}

// Only CVEs with a PoC are listed. Lookup already sorts by KEV, then severity
// and CVSS.
func (m tuiModel) visibleCVEs() []intel.CVE {
	var out []intel.CVE
	for _, cve := range m.autoRep.CVEs {
		if cve.Severity.Rank() < m.autoRep.MinSeverity().Rank() {
			continue
		}
		if len(m.autoRep.PoCs[cve.ID]) > 0 {
			out = append(out, cve)
		}
	}
	return out
}
