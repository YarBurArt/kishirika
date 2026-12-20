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

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m.clampViews(), nil
	case tea.MouseMsg:
		if msg.Button == tea.MouseButtonWheelUp {
			return m.moveSel(-3)
		}
		if msg.Button == tea.MouseButtonWheelDown {
			return m.moveSel(3)
		}
		if msg.Button == tea.MouseButtonLeft && msg.Action == tea.MouseActionPress {
			return m.handleClick(msg.X, msg.Y)
		}
	case hardDoneMsg:
		m.result, m.info, m.infoLoaded = msg.res, msg.info, true
		m.hardRunning, m.hardLoaded = false, true
		m.findSel, m.findTop = 0, 0
	case autoDoneMsg:
		if msg.run != m.autoRun {
			return m, nil // result from a cancelled, restarted run
		}
		m.autoRunning, m.autoDone = false, true
		m.autoRep = msg.rep
		m.cveSel, m.cveTop = 0, 0
		if m.autoCancelled {
			m.autoErr = "" // Cancelling is expected here, so there is no error to show.
		} else if msg.err != nil {
			m.autoErr = msg.err.Error()
		} else {
			m.autoErr = ""
		}
	case tickMsg:
		m.frame++
		if m.autoRunning && m.liveBuf != nil {
			m.liveLines = m.liveBuf.snapshot()
		}
		if m.hardRunning || m.autoRunning {
			return m, tickCmd()
		}
	case tea.KeyMsg:
		return m.updateKey(msg)
	}
	return m, nil
}

func (m tuiModel) moveSel(delta int) (tea.Model, tea.Cmd) {
	switch m.tab {
	case tabHardening:
		m = m.withFindSel(m.findSel + delta)
	case tabAuto:
		if m.autoRunning {
			// Scroll the live tail instead of a selection.
			maxBack := max(0, len(m.liveLines)-m.liveWindow())
			m.liveBack = clampSel(m.liveBack-delta, maxBack+1)
		} else {
			m = m.withCVESel(m.cveSel + delta)
		}
	case tabFilters:
		m.filterSel = clampSel(m.filterSel+delta, 4)
	}
	return m, nil
}

// clampViews keeps the highlight on screen after a list or window change.
func (m tuiModel) clampViews() tuiModel {
	// withFindSel/withCVESel also pull the viewport back to the selection
	// when pageLines() shrinks on a window resize.
	return m.withFindSel(m.findSel).withCVESel(m.cveSel)
}

func clampTop(top, total, page int) int {
	return min(max(0, top), max(0, total-page))
}

// withFindSel and withCVESel move the selection with minimal scrolling: the
// viewport only moves when the selection leaves it, so clicking a visible
// row never makes the list jump.
func (m tuiModel) withFindSel(sel int) tuiModel {
	n := len(m.visibleFindings())
	m.findSel = clampSel(sel, n)
	page := m.pageLines()
	if m.findSel < m.findTop {
		m.findTop = m.findSel
	}
	if m.findSel >= m.findTop+page {
		m.findTop = m.findSel - page + 1
	}
	m.findTop = clampTop(m.findTop, n, page)
	return m
}

func (m tuiModel) withCVESel(sel int) tuiModel {
	n := len(m.visibleCVEs())
	m.cveSel = clampSel(sel, n)
	page := m.pageLines()
	if m.cveSel < m.cveTop {
		m.cveTop = m.cveSel
	}
	if m.cveSel >= m.cveTop+page {
		m.cveTop = m.cveSel - page + 1
	}
	m.cveTop = clampTop(m.cveTop, n, page)
	return m
}

func (m tuiModel) liveWindow() int { return max(5, m.height-8) }

// handleClick implements tab clicks and row selection. Coordinates are
// 0-based screen cells matching View() lines.
func (m tuiModel) handleClick(x, y int) (tea.Model, tea.Cmd) {
	if y == 0 {
		// Title row: "kishirika" (9) + 3 spaces, then padded tab labels.
		pos := 12
		for i, name := range tabNames {
			width := len(name) + 3 // padding 1+1 + trailing space in View
			if x >= pos && x < pos+width {
				m.tab = i
				return m, nil
			}
			pos += width
		}
		return m, nil
	}
	switch m.tab {
	case tabHardening:
		if !m.hardLoaded || m.hardRunning {
			return m, nil
		}
		findings := m.visibleFindings()
		idx := m.findTop + (y - m.hardeningRowTop())
		if idx >= 0 && idx < len(findings) {
			m = m.withFindSel(idx)
		}
	case tabAuto:
		if m.autoRunning || !m.autoDone {
			return m, nil
		}
		visible := m.visibleCVEs()
		idx := m.cveTop + (y - m.autoRowTop())
		if idx >= 0 && idx < len(visible) {
			m = m.withCVESel(idx)
		}
	case tabFilters:
		row := y - 4 // pane border on line 3, first row on line 4
		if row >= 0 && row < 4 {
			m.filterSel = row
			return m.activateFilter("enter")
		}
	}
	return m, nil
}

func (m tuiModel) hardeningRowTop() int {
	y := 3
	if m.hardRunning || !m.hardLoaded {
		y += 2
	} else {
		y += len(m.result.Families) + 1
	}
	return y + 1 // pane top border
}

func (m tuiModel) autoRowTop() int {
	y := 3
	if m.autoErr != "" {
		y++
	}
	if m.autoCancelled {
		y++
	}
	return y + 3 // stats line, blank, pane top border
}

func clampSel(sel, total int) int {
	return min(max(0, sel), max(0, total-1))
}

func (m tuiModel) updateKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	switch msg.String() {
	case "ctrl+c":
		if m.stop != nil {
			m.stop()
		}
		return m, tea.Quit
	case "q", "esc":
		// q/esc cancel a running check without leaving the app.
		if m.autoRunning {
			return m.cancelAuto()
		}
		if m.tab == tabAuto {
			m.tab = tabHardening
			return m, nil
		}
		if m.autoErr != "" {
			m.autoErr = ""
		}
		return m, nil
	case "tab":
		m.tab = (m.tab + 1) % len(tabNames)
		return m, nil
	case "shift+tab":
		m.tab = (m.tab + len(tabNames) - 1) % len(tabNames)
		return m, nil
	case "1", "2", "3":
		m.tab = int(msg.String()[0] - '1')
		return m, nil
	}
	switch m.tab {
	case tabHardening:
		return m.updateHardening(msg)
	case tabAuto:
		return m.updateAuto(msg)
	case tabFilters:
		return m.updateFilters(msg)
	}
	return m, nil
}

// cancelAuto stops the check and keeps whatever the pipeline found. A later
// enter gets a fresh context.
func (m tuiModel) cancelAuto() (tea.Model, tea.Cmd) {
	if m.stop != nil {
		m.stop()
	}
	m.autoCancelled = true
	m.autoRunning = false
	m.liveBack = 0
	return m, nil
}

func (m tuiModel) updateHardening(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		return m.moveSel(-1)
	case "down", "j":
		return m.moveSel(1)
	case "pgup":
		return m.moveSel(-m.pageLines())
	case "pgdown":
		return m.moveSel(m.pageLines())
	case "g", "home":
		m = m.withFindSel(0)
	case "G", "end":
		m = m.withFindSel(len(m.visibleFindings()) - 1)
	case "v":
		m.verbose = !m.verbose
		m = m.withFindSel(0)
	case "r":
		if !m.hardRunning {
			m.hardRunning = true
			return m, tea.Batch(m.hardeningCmd(), tickCmd())
		}
	}
	return m, nil
}

func (m tuiModel) updateAuto(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.autoRunning {
		switch msg.String() {
		case "up", "k":
			return m.moveSel(-1)
		case "down", "j":
			return m.moveSel(1)
		case "pgup":
			return m.moveSel(-m.liveWindow())
		case "pgdown":
			return m.moveSel(m.liveWindow())
		case "g", "home":
			m.liveBack = max(0, len(m.liveLines)-m.liveWindow())
			return m, nil
		case "G", "end":
			m.liveBack = 0
			return m, nil
		}
		return m, nil
	}
	switch msg.String() {
	case "enter", "r":
		m.autoRun++
		m.ctx, m.stop = context.WithCancel(context.Background())
		m.liveBuf = &lineBuffer{}
		m.liveLines = nil
		m.liveBack = 0
		m.autoCancelled = false
		m.autoRunning = true
		m.autoDone = false
		m.autoErr = ""
		return m, tea.Batch(m.autoCmd(), tickCmd())
	case "up", "k":
		return m.moveSel(-1)
	case "down", "j":
		return m.moveSel(1)
	case "pgup":
		return m.moveSel(-m.pageLines())
	case "pgdown":
		return m.moveSel(m.pageLines())
	case "g", "home":
		m = m.withCVESel(0)
	case "G", "end":
		m = m.withCVESel(len(m.visibleCVEs()) - 1)
	case "c":
		return m.copyLinks()
	case "e":
		return m.exportLinks()
	}
	return m, nil
}

// cveLinks collects exploit links for a CVE: found PoC URLs plus references
// that pass the same rule (CVE id in the GitHub repo name, or a raw .c file).
// CVE records such as CVEProject/cvelistV5 are not exploits and are dropped.
func cveLinks(rep autocheck.Report, cve intel.CVE) []string {
	raw := make([]string, 0, len(rep.PoCs[cve.ID])+len(cve.ExploitRefs)+len(cve.References))
	for _, poc := range rep.PoCs[cve.ID] {
		if poc.URL != "" {
			raw = append(raw, poc.URL)
		} else if poc.Repo != "" {
			raw = append(raw, "https://github.com/"+poc.Repo)
		}
	}
	for _, ref := range append(append([]string{}, cve.ExploitRefs...), cve.References...) {
		if _, ok := intel.PoCFromURL(cve.ID, ref); ok {
			raw = append(raw, ref)
		}
	}
	seen := make(map[string]bool, len(raw))
	links := make([]string, 0, len(raw))
	for _, link := range raw {
		if link != "" && !seen[link] {
			seen[link] = true
			links = append(links, link)
		}
	}
	return links
}

// copyLinks writes links to the clipboard with OSC 52 so copying works even
// while the alternate screen and mouse capture are active.
func (m tuiModel) copyLinks() (tea.Model, tea.Cmd) {
	visible := m.visibleCVEs()
	if len(visible) == 0 {
		return m, nil
	}
	links := cveLinks(m.autoRep, visible[min(m.cveSel, len(visible)-1)])
	if len(links) == 0 {
		m.notice = "no links for this CVE"
		return m, nil
	}
	text := strings.Join(links, "\n") + "\n"
	if m.out == nil {
		m.notice = "clipboard unavailable"
		return m, nil
	}
	_, err := fmt.Fprintf(m.out, "\x1b]52;c;%s\x1b\\", base64.StdEncoding.EncodeToString([]byte(text)))
	if err != nil {
		m.notice = "copy failed: " + err.Error()
		return m, nil
	}
	m.notice = fmt.Sprintf("copied %d links", len(links))
	return m, nil
}

// exportLinks is the fallback for terminals that ignore OSC 52.
func (m tuiModel) exportLinks() (tea.Model, tea.Cmd) {
	const path = "kishirika-links.txt"
	var lines []string
	for _, cve := range m.visibleCVEs() {
		links := cveLinks(m.autoRep, cve)
		if len(links) == 0 {
			continue
		}
		lines = append(lines, cve.ID)
		for _, link := range links {
			lines = append(lines, "  "+link)
		}
	}
	if len(lines) == 0 {
		m.notice = "no links to export"
		return m, nil
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		m.notice = "export failed: " + err.Error()
		return m, nil
	}
	m.notice = "links written to " + path
	return m, nil
}

func (m tuiModel) updateFilters(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		return m.moveSel(-1)
	case "down", "j":
		return m.moveSel(1)
	case "left", "right", "h", "l", " ", "enter":
		return m.activateFilter(msg.String())
	}
	return m, nil
}

func (m tuiModel) activateFilter(key string) (tea.Model, tea.Cmd) {
	switch m.filterSel {
	case 0:
		if key == "left" || key == "h" {
			m.minSevIdx = max(0, m.minSevIdx-1)
		} else {
			m.minSevIdx = (m.minSevIdx + 1) % len(severities)
		}
	case 1:
		m.famSysctl = !m.famSysctl
	case 2:
		m.famSELinux = !m.famSELinux
	case 3:
		m.verbose = !m.verbose
		m.findSel, m.findTop = 0, 0
	}
	return m.clampViews(), nil
}

// pageLines is the table height: terminal minus header, stats, detail
// strip and footer.
func (m tuiModel) pageLines() int { return max(5, m.height-16) }

func (m tuiModel) spin() string { return spinner[m.frame%len(spinner)] }

