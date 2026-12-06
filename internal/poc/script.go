package poc

import (
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Snapshot is one side's parameters.
type Snapshot struct {
	Kernel  string            `json:"kernel,omitempty"`
	UID     string            `json:"uid,omitempty"`
	Cmdline string            `json:"cmdline,omitempty"`
	Sysctls map[string]string `json:"sysctls,omitempty"`
}

var hardening = []string{
	"mitigations", "pti", "spectre", "ssbd", "l1tf", "mds", "tsx", "srbds",
	"mmio_stale_data", "retbleed", "gds", "rfds", "reg_file_data_sampling",
	"iommu", "intel_iommu", "amd_iommu", "slab_nomerge", "init_on_alloc",
	"init_on_free", "page_alloc.shuffle", "random.trust_cpu", "vsyscall",
	"lockdown", "nosmt", "kptr_restrict",
}

var vmOnly = []string{
	"BOOT_IMAGE", "root", "rootflags", "rootfstype", "rd.", "resume", "luks",
	"init", "initrd", "console", "earlyprintk", "rhgb", "splash", "quiet",
	"loglevel", "virtme_", "virtme.", "ro", "rw", "nr_open", "panic", "reboot",
}

// bootArgs keeps only hardening-related parameters. root=, rd.* and luks.*
// are what made the old microVM time out.
func bootArgs(raw string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, token := range strings.Fields(raw) {
		key, _, _ := strings.Cut(token, "=")
		if !hasAnyPrefix(key, hardening) {
			continue
		}
		if seen[token] {
			continue
		}
		seen[token] = true
		out = append(out, token)
	}
	return out
}

var safeSysctl = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func sysctlWrite(key, value string) (string, bool) {
	if !safeSysctl.MatchString(key) || strings.Contains(key, "..") || strings.HasPrefix(key, ".") {
		return "", false
	}
	escaped := strings.ReplaceAll(value, "'", `'\''`)
	return fmt.Sprintf("{ printf '%%s' '%s' > /proc/sys/%s; } 2>/dev/null || true", escaped, strings.ReplaceAll(key, ".", "/")), true
}

//go:embed template_runner.sh
var runnerTemplate string

func guestScript(p plan, nonce string, host Snapshot, args string) string {
	var sysctlWrites, sysctlReads strings.Builder
	for _, key := range sortedKeys(host.Sysctls) {
		if line, ok := sysctlWrite(key, host.Sysctls[key]); ok {
			sysctlWrites.WriteString(line)
			sysctlWrites.WriteByte('\n')
		}
		path := strings.ReplaceAll(key, ".", "/")
		fmt.Fprintf(&sysctlReads, "printf 'KISHIRIKA_GUEST_SYSCTL=%s=%%s\\n' \"$(cat /proc/sys/%s 2>/dev/null)\"\n", key, path)
	}

	command, name := "", ""
	if p.run != "" {
		command = fmt.Sprintf("kishirika_cmd=%q\n", p.run)
		name = fmt.Sprintf("printf 'KISHIRIKA_POC_NAME=%s\\n' %q\n", p.name, p.name)
	}
	if trimmed := strings.TrimSpace(args); trimmed != "" {
		args = " " + trimmed
	} else {
		args = ""
	}

	// NewReplacer is single-pass, so inserted values cannot expand placeholders.
	return strings.NewReplacer(
		"@KISHIRIKA_SYSCTL_WRITE@", sysctlWrites.String(),
		"@KISHIRIKA_SYSCTL_READ@", sysctlReads.String(),
		"@KISHIRIKA_BUILD@", p.command+"\n",
		"@KISHIRIKA_PRIVDROP_FAIL@", fmt.Sprintf("  printf '%s126\\n'\n", noncePattern(nonce)),
		"@KISHIRIKA_POC_COMMAND@", command,
		"@KISHIRIKA_NO_BINARY_RESULT@", fmt.Sprintf("    printf '%s127\\n'\n", noncePattern(nonce)),
		"@KISHIRIKA_POC_NAME@", name,
		"@KISHIRIKA_POC_ARGS@", args,
		"@KISHIRIKA_RESULT@", fmt.Sprintf("printf '%s%%s\\n' \"$kishirika_poc_rc\"\n", noncePattern(nonce)),
	).Replace(runnerTemplate)
}

type guestData struct {
	snapshot  Snapshot
	buildLog  string
	pocLog    string
	buildRC   *int
	pocRC     *int
	resultRC  *int
	noBinary  bool
	sawStart  bool
	postRoot  bool
	fsChanged []string
	pocName   string
	runUID    string
	kernelLog string
	console   []byte // raw stdout for failure evidence; avoids another copy
}

func parseInt(raw string) (*int, bool) {
	value, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return nil, false
	}
	return &value, true
}

func parseGuest(console []byte, nonce string) guestData {
	guest := guestData{console: console, snapshot: Snapshot{Sysctls: make(map[string]string)}}
	// All sections share one buffer: they are contiguous, so spans avoid a
	// copy per line.
	var logs bytes.Buffer
	logs.Grow(len(console))
	section, sectionStart := "", 0
	var buildSpan, pocSpan, dmesgSpan [2]int
	resultPattern := []byte(noncePattern(nonce))

	for offset := 0; offset < len(console); {
		end := bytes.IndexByte(console[offset:], '\n')
		if end < 0 {
			end = len(console)
		} else {
			end += offset
		}
		line := console[offset:end]
		offset = end + 1

		matched := true
		switch {
		case bytes.HasPrefix(line, []byte("KISHIRIKA_GUEST_KERNEL=")):
			guest.snapshot.Kernel = string(bytes.TrimPrefix(line, []byte("KISHIRIKA_GUEST_KERNEL=")))
		case bytes.HasPrefix(line, []byte("KISHIRIKA_GUEST_UID=")):
			guest.snapshot.UID = string(bytes.TrimPrefix(line, []byte("KISHIRIKA_GUEST_UID=")))
		case bytes.HasPrefix(line, []byte("KISHIRIKA_GUEST_CMDLINE=")):
			guest.snapshot.Cmdline = string(bytes.TrimPrefix(line, []byte("KISHIRIKA_GUEST_CMDLINE=")))
		case bytes.HasPrefix(line, []byte("KISHIRIKA_GUEST_SYSCTL=")):
			rest := bytes.TrimPrefix(line, []byte("KISHIRIKA_GUEST_SYSCTL="))
			if key, value, ok := bytes.Cut(rest, []byte("=")); ok {
				guest.snapshot.Sysctls[string(key)] = string(value)
			}
		case bytes.HasPrefix(line, []byte("KISHIRIKA_RUN_UID=")):
			guest.runUID = string(bytes.TrimPrefix(line, []byte("KISHIRIKA_RUN_UID=")))
		case bytes.HasPrefix(line, []byte("KISHIRIKA_POC_NAME=")):
			guest.pocName = string(bytes.TrimPrefix(line, []byte("KISHIRIKA_POC_NAME=")))
		case bytes.Equal(line, []byte("KISHIRIKA_START")):
			guest.sawStart = true
		case bytes.Equal(line, []byte("KISHIRIKA_BUILD_START")):
			section, sectionStart = "build", logs.Len()
		case bytes.HasPrefix(line, []byte("KISHIRIKA_BUILD_END=")):
			buildSpan, section = [2]int{sectionStart, logs.Len()}, ""
			guest.buildRC, _ = parseInt(string(bytes.TrimPrefix(line, []byte("KISHIRIKA_BUILD_END="))))
		case bytes.Equal(line, []byte("KISHIRIKA_DMESG_START")):
			section, sectionStart = "dmesg", logs.Len()
		case bytes.Equal(line, []byte("KISHIRIKA_DMESG_END")):
			dmesgSpan, section = [2]int{sectionStart, logs.Len()}, ""
		case bytes.Equal(line, []byte("KISHIRIKA_POC_START")):
			section, sectionStart = "poc", logs.Len()
		case bytes.HasPrefix(line, []byte("KISHIRIKA_POC_END=")):
			pocSpan, section = [2]int{sectionStart, logs.Len()}, ""
			guest.pocRC, _ = parseInt(string(bytes.TrimPrefix(line, []byte("KISHIRIKA_POC_END="))))
		case bytes.Equal(line, []byte("KISHIRIKA_NO_BINARY")):
			guest.noBinary = true
		case bytes.Equal(line, []byte("KISHIRIKA_POST_ROOT=1")):
			guest.postRoot = true
		case bytes.HasPrefix(line, []byte("KISHIRIKA_FS_CHANGED=")):
			guest.fsChanged = append(guest.fsChanged, string(bytes.TrimPrefix(line, []byte("KISHIRIKA_FS_CHANGED="))))
		case bytes.HasPrefix(line, resultPattern):
			if rc, ok := parseInt(string(bytes.TrimPrefix(line, resultPattern))); ok {
				guest.resultRC = rc
			}
		default:
			matched = false
		}
		if !matched && section != "" {
			logs.Write(line)
			logs.WriteByte('\n')
		}
	}

	data := logs.Bytes()
	guest.buildLog = string(data[buildSpan[0]:buildSpan[1]])
	guest.pocLog = string(data[pocSpan[0]:pocSpan[1]])
	guest.kernelLog = string(data[dmesgSpan[0]:dmesgSpan[1]])
	return guest
}

// Change is one parameter that differs between host and guest.
type Change struct {
	Key      string `json:"key"`
	Host     string `json:"host,omitempty"`
	Guest    string `json:"guest,omitempty"`
	VMOnly   bool   `json:"vm_only,omitempty"`
	Changed  bool   `json:"changed,omitempty"`
	Expected bool   `json:"expected,omitempty"`
}

type ParamDiff struct {
	Kernel  string   `json:"kernel,omitempty"`
	Cmdline []Change `json:"cmdline,omitempty"`
	Sysctl  []Change `json:"sysctl,omitempty"`
}

func (d ParamDiff) Unexpected() int {
	count := 0
	for _, group := range [][]Change{d.Cmdline, d.Sysctl} {
		for _, change := range group {
			if !change.Expected {
				count++
			}
		}
	}
	return count
}

func parseCmdline(raw string) map[string]string {
	values := make(map[string]string)
	for _, token := range strings.Fields(raw) {
		key, value, _ := strings.Cut(token, "=")
		if key != "" {
			values[key] = value
		}
	}
	return values
}

func diffCmdline(hostRaw, guestRaw string) []Change {
	host := parseCmdline(hostRaw)
	guest := parseCmdline(guestRaw)
	keys := make(map[string]struct{}, len(host)+len(guest))
	for key := range host {
		keys[key] = struct{}{}
	}
	for key := range guest {
		keys[key] = struct{}{}
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)

	var changes []Change
	for _, key := range ordered {
		hostValue, inHost := host[key]
		guestValue, inGuest := guest[key]
		if inHost && inGuest && hostValue == guestValue {
			continue
		}
		change := Change{
			Key:      key,
			Host:     hostValue,
			Guest:    guestValue,
			Changed:  inHost && inGuest,
			VMOnly:   !inHost,
			Expected: hasAnyPrefix(key, vmOnly),
		}
		changes = append(changes, change)
	}
	return changes
}

func diffSysctl(host, guest map[string]string) []Change {
	keys := make(map[string]struct{}, len(host)+len(guest))
	for key := range host {
		keys[key] = struct{}{}
	}
	for key := range guest {
		keys[key] = struct{}{}
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)

	var changes []Change
	for _, key := range ordered {
		hostValue, inHost := host[key]
		guestValue, inGuest := guest[key]
		if inHost && inGuest && strings.TrimSpace(hostValue) == strings.TrimSpace(guestValue) {
			continue
		}
		changes = append(changes, Change{Key: key, Host: hostValue, Guest: guestValue, Changed: inHost && inGuest})
	}
	return changes
}

func diffSnapshots(host, guest Snapshot) *ParamDiff {
	diff := &ParamDiff{Kernel: guest.Kernel, Cmdline: diffCmdline(host.Cmdline, guest.Cmdline), Sysctl: diffSysctl(host.Sysctls, guest.Sysctls)}
	return diff
}
