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

func (m tuiModel) View() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("kishirika"))
	b.WriteString("   ")
	for i, name := range tabNames {
		if i == m.tab {
			b.WriteString(tabActive.Render(name))
		} else {
			b.WriteString(tabInactive.Render(name))
		}
		b.WriteString(" ")
	}
	b.WriteString("\n")
	b.WriteString(dimStyle.Render(m.hostLine()))
	b.WriteString("\n\n")

	switch m.tab {
	case tabHardening:
		b.WriteString(m.hardeningView())
	case tabAuto:
		b.WriteString(m.autoView())
	case tabFilters:
		b.WriteString(m.filtersView())
	}
	b.WriteString("\n" + dimStyle.Render(m.helpLine()))
	return b.String()
}

func (m tuiModel) hostLine() string {
	if !m.infoLoaded {
		return "loading host…"
	}
	parts := []string{m.info.Hostname, m.info.Kernel, m.info.Distro, m.info.Arch}
	if m.info.SELinux != nil {
		parts = append(parts, "selinux "+m.info.SELinux.String())
	}
	var keep []string
	for _, p := range parts {
		if p != "" {
			keep = append(keep, p)
		}
	}
	return strings.Join(keep, "  ")
}

func (m tuiModel) helpLine() string {
	var help string
	switch m.tab {
	case tabHardening:
		help = "tab switch  j/k PgUp/PgDn g/G scroll  wheel  v verbose  r re-run  q/esc cancel running check  ctrl+c quit"
	case tabAuto:
		if m.autoRunning {
			help = "running  q/esc cancel check (keeps results)  j/k PgUp/PgDn g/G scroll  ctrl+c quit"
		} else {
			help = "tab switch  enter/r run  j/k PgUp/PgDn g/G scroll  c copy links  e export  q back to hardening  ctrl+c quit"
		}
	default:
		help = "tab switch  j/k rows  ←/→/space/enter change  q/esc cancel running check  ctrl+c quit"
	}
	if m.notice != "" {
		help = m.notice + "   " + help
	}
	return help
}

func (m tuiModel) paneWidth() int { return max(40, m.width-4) }

func (m tuiModel) hardeningView() string {
	var b strings.Builder
	if m.hardRunning {
		b.WriteString(secondStyle.Render(m.spin()+" checking host…") + "\n\n")
	} else if !m.hardLoaded {
		b.WriteString(dimStyle.Render("press r to run checks") + "\n\n")
	} else {
		for _, fam := range m.result.Families {
			b.WriteString(familySummary(fam) + "\n")
		}
		b.WriteString("\n")
	}
	findings := m.visibleFindings()
	var table strings.Builder
	start := m.findTop
	for i := start; i < min(len(findings), start+m.pageLines()); i++ {
		f := findings[i]
		line := fmt.Sprintf("  %-9s %-5s %s", sevText(f.Severity), f.Status, f.Key)
		if i == m.findSel {
			table.WriteString(accentStyle.Render("▸") + selectedStyle.Render(line[2:]) + "\n")
		} else {
			table.WriteString(secondStyle.Render(line) + "\n")
		}
	}
	if len(findings) == 0 && m.hardLoaded {
		table.WriteString(dimStyle.Render("  nothing matches the current filters") + "\n")
	}
	b.WriteString(paneStyle.Width(m.paneWidth()).Render(table.String()))
	b.WriteString("\n")
	var detail string
	if m.hardLoaded && len(findings) > 0 {
		detail = findingDetail(findings[min(m.findSel, len(findings)-1)], m.paneWidth()-4)
	} else {
		detail = dimStyle.Render("Select a finding to see details.")
	}
	b.WriteString(paneStyle.Width(m.paneWidth()).Render(detail))
	return b.String()
}

func familySummary(fam check.Family) string {
	if !fam.Ran {
		return fmt.Sprintf("%s: not checked (%s)", fam.Name, fam.Reason)
	}
	var c check.Counts
	for _, f := range fam.Findings {
		c.Add(f)
	}
	line := fmt.Sprintf("%s %d pass  ", fam.Name, c.Pass)
	if c.Fail > 0 {
		line += failStyle.Render(fmt.Sprintf("%d fail", c.Fail))
	} else {
		line += passStyle.Render("0 fail")
	}
	line += fmt.Sprintf("  %d skip", c.Skip)
	return line
}

func findingDetail(f check.Finding, width int) string {
	var b strings.Builder
	// The row already shows key, status and severity; only add what it lacks.
	fmt.Fprintf(&b, "expect %s  actual %s", f.Expect, f.Actual)
	if f.Reason != "" {
		fmt.Fprintf(&b, "  %s", f.Reason)
	}
	b.WriteString("\n")
	if f.Rationale != "" {
		b.WriteString(wrapText(f.Rationale, width) + "\n")
	}
	return b.String()
}

func (m tuiModel) autoView() string {
	if m.autoRunning || (m.autoCancelled && !m.autoDone) {
		var b strings.Builder
		if m.autoCancelled {
			b.WriteString(secondStyle.Render("auto-check cancelled, results so far") + "\n\n")
		} else {
			b.WriteString(secondStyle.Render(m.spin()+" auto-check running") + "\n\n")
		}
		lines := m.liveLines
		end := max(0, len(lines)-m.liveBack)
		start := max(0, end-m.liveWindow())
		for _, line := range lines[start:end] {
			b.WriteString(line + "\n")
		}
		if len(lines) == 0 {
			b.WriteString(dimStyle.Render("contacting OSV / NVD / CISA KEV…"))
		}
		return paneStyle.Width(m.paneWidth()).Render(b.String())
	}
	if !m.autoDone {
		return paneStyle.Width(m.paneWidth()).Render(
			"Press enter to start the full pipeline:\n\n" +
				"  1. OSV affected-set by kernel version (kernel CNA ranges)\n" +
				"  2. NVD CVSS metadata + CISA KEV annotation\n" +
				"  3. PoC search: NVD exploit refs first, then GitHub (all CVEs)\n" +
				"  4. Up to 4 parallel PoC runs in microVMs\n")
	}
	s := m.autoRep.Summary()
	visible := m.visibleCVEs()
	var b strings.Builder
	if m.autoErr != "" {
		b.WriteString(errStyle.Render("error: "+m.autoErr) + "\n")
	}
	if m.autoCancelled {
		b.WriteString(secondStyle.Render("auto-check cancelled, showing results found so far") + "\n")
	}
	fmt.Fprintf(&b, "%d affected  %s  %d with PoC  %d runs  ", s.CVEs, kevText(s.InKEV), s.WithPoC, s.Runs)
	if s.Reproduced > 0 {
		b.WriteString(accentStyle.Render(fmt.Sprintf("%d reproduced", s.Reproduced)))
	} else {
		b.WriteString("0 reproduced")
	}
	b.WriteString("\n\n")

	var table strings.Builder
	start := m.cveTop
	for i := start; i < min(len(visible), start+m.pageLines()); i++ {
		line := cveRow(m.autoRep, visible[i])
		if i == m.cveSel {
			table.WriteString(accentStyle.Render("▸") + selectedStyle.Render(line[2:]) + "\n")
		} else {
			table.WriteString(line + "\n")
		}
	}
	if len(visible) == 0 {
		table.WriteString(dimStyle.Render("  no PoCs found for this kernel") + "\n")
	}
	if len(visible) > m.pageLines() {
		fmt.Fprintf(&table, "%s\n", dimStyle.Render(fmt.Sprintf("  %d/%d", min(m.cveSel+1, len(visible)), len(visible))))
	}
	b.WriteString(paneStyle.Width(m.paneWidth()).Render(table.String()))
	b.WriteString("\n")
	var detail string
	if len(visible) > 0 {
		detail = cveDetail(m.autoRep, visible[min(m.cveSel, len(visible)-1)], m.paneWidth()-4)
	} else {
		detail = dimStyle.Render("No CVE selected.")
	}
	b.WriteString(paneStyle.Width(m.paneWidth()).Render(detail))
	return b.String()
}

func kevText(n int) string {
	if n == 0 {
		return "0 in KEV"
	}
	return accentStyle.Render(fmt.Sprintf("%d in KEV", n))
}

func cveRow(rep autocheck.Report, cve intel.CVE) string {
	kev := "    "
	if cve.InKEV {
		kev = accentStyle.Render("KEV ")
	}
	score := "    -"
	if cve.CVSS != nil {
		score = fmt.Sprintf("%5.1f", *cve.CVSS)
	}
	pocs := rep.PoCs[cve.ID]
	pocText := "-"
	if len(pocs) > 0 {
		pocText = fmt.Sprintf("%d PoC", len(pocs))
	}
	run := "-"
	for _, r := range rep.Runs {
		if r.CVE == cve.ID && r.Skipped == "" {
			run = runStatus(r.Outcome.Verdict, r.Outcome.Vulnerability, r.Outcome.Reason)
			break
		}
	}
	return fmt.Sprintf("  %-16s %-9s %s %s %-7s %s", cve.ID, sevText(cve.Severity), score, kev, pocText, runVerdict(run))
}

func runVerdict(s string) string {
	switch {
	case strings.HasPrefix(s, "reproduced"):
		return accentStyle.Render(s)
	case strings.HasPrefix(s, "failed"):
		return failStyle.Render(s)
	case strings.HasPrefix(s, "ran-clean"):
		return passStyle.Render(s)
	default:
		return secondStyle.Render(s)
	}
}

func cveDetail(rep autocheck.Report, cve intel.CVE, width int) string {
	var b strings.Builder
	// The row already has the ID and verdict, so show the description and links.
	if cve.Description != "" {
		b.WriteString(wrapText(cve.Description, width) + "\n")
	}
	links := cveLinks(rep, cve)
	const maxLinks = 8
	for i, link := range links {
		if i >= maxLinks {
			fmt.Fprintf(&b, "+%d more links (e exports all)\n", len(links)-maxLinks)
			break
		}
		b.WriteString(link + "\n")
	}
	if b.Len() == 0 {
		return dimStyle.Render("No description or links for this CVE.")
	}
	return b.String()
}

func runStatus(verdict, vuln, reason string) string {
	s := verdict
	if vuln != "" {
		s += " (" + vuln + ")"
	}
	if reason != "" {
		s += " " + reason
	}
	return s
}

func (m tuiModel) filtersView() string {
	rows := []struct{ label, value string }{
		{"Min severity", "◂ " + string(m.minSeverity()) + " ▸"},
		{"Family sysctl", checkbox(m.famSysctl)},
		{"Family selinux", checkbox(m.famSELinux)},
		{"Verbose (show passing)", checkbox(m.verbose)},
	}
	var b strings.Builder
	for i, row := range rows {
		line := fmt.Sprintf("%-24s %s", row.label, row.value)
		if i == m.filterSel {
			b.WriteString(accentStyle.Render("▸") + selectedStyle.Render(" "+line) + "\n")
		} else {
			b.WriteString(secondStyle.Render("  "+line) + "\n")
		}
	}
	b.WriteString("\n" + dimStyle.Render("Filters apply live to the Hardening tab and to the next auto-check run."))
	return paneStyle.Width(m.paneWidth()).Render(b.String())
}

func checkbox(on bool) string {
	if on {
		return "[x]"
	}
	return "[ ]"
}

func sevText(s check.Severity) string {
	if s == "" {
		return "-"
	}
	return strings.ToLower(string(s))
}

func wrapText(s string, width int) string {
	if width <= 0 {
		width = 40
	}
	var out []string
	for _, para := range strings.Split(s, "\n") {
		line := ""
		for _, word := range strings.Fields(para) {
			if line == "" {
				line = word
			} else if len(line)+1+len(word) <= width {
				line += " " + word
			} else {
				out = append(out, line)
				line = word
			}
		}
		if line != "" {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func runTUI(stdin io.Reader, stdout, stderr io.Writer, linux *host.Linux, d deps) int {
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	model := initialModel(linux, d)
	model.out = stdout
	program := tea.NewProgram(model,
		tea.WithInput(stdin), tea.WithOutput(stdout),
		tea.WithAltScreen(), tea.WithMouseCellMotion())
	if _, err := program.Run(); err != nil {
		fmt.Fprintf(stderr, "kishirika: %v\n", err)
		return exitUsage
	}
	return exitClean
}
