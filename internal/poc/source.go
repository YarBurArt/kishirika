package poc

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// stage copies or downloads the PoC into a temp dir, so the user's checkout
// is never built in place.
func (r *Runner) stage(ctx context.Context, source string) (string, func(), error) {
	if strings.TrimSpace(source) == "" {
		return "", nil, errors.New("empty PoC source")
	}
	dir, err := r.MkdirTemp("", "kishirika-poc-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }

	info, statErr := os.Stat(source)
	switch {
	case statErr == nil && info.IsDir():
		if err := r.CopyFS(dir, os.DirFS(source)); err != nil {
			cleanup()
			return "", nil, fmt.Errorf("copy %s: %w", source, err)
		}
		return dir, cleanup, nil
	case statErr == nil:
		if err := r.stageFile(source, dir); err != nil {
			cleanup()
			return "", nil, err
		}
		return dir, cleanup, nil
	case !errors.Is(statErr, os.ErrNotExist):
		cleanup()
		return "", nil, fmt.Errorf("stat %s: %w", source, statErr)
	}

	parsed, err := url.Parse(source)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		cleanup()
		return "", nil, fmt.Errorf("%q is neither a local path nor an https URL", source)
	}
	if strings.HasSuffix(parsed.Path, ".c") {
		data, err := r.Fetch(ctx, source)
		if err != nil {
			cleanup()
			return "", nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "poc.c"), data, 0o600); err != nil {
			cleanup()
			return "", nil, err
		}
		return dir, cleanup, nil
	}
	repo, subdir, ref, ok := splitRepoURL(parsed)
	if !ok {
		cleanup()
		return "", nil, fmt.Errorf("%q is neither a local path nor a supported https repository URL", source)
	}
	cloneDir := dir
	if subdir != "" {
		cloneDir, err = r.MkdirTemp("", "kishirika-clone-*")
		if err != nil {
			cleanup()
			return "", nil, err
		}
		cleanup = func() { _ = os.RemoveAll(dir); _ = os.RemoveAll(cloneDir) }
	}
	args := []string{"clone", "--depth", "1"}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, "--", repo, cloneDir)
	if _, stderr, err := r.Exec(ctx, "", "git", args...); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("git clone %s: %w: %s", repo, err, strings.TrimSpace(string(stderr)))
	}
	if subdir == "" {
		return dir, cleanup, nil
	}
	if err := r.CopyFS(dir, os.DirFS(filepath.Join(cloneDir, filepath.FromSlash(subdir)))); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("copy %s: %w", subdir, err)
	}
	return dir, cleanup, nil
}

// splitRepoURL takes repo, GitHub tree and repo/subdir URLs; V12's monorepo
// uses the tree form.
func splitRepoURL(parsed *url.URL) (repo, subdir, ref string, ok bool) {
	if parsed.Scheme != "https" || parsed.Host == "" {
		return "", "", "", false
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", false
	}
	parts[1] = strings.TrimSuffix(parts[1], ".git")
	repo = "https://" + parsed.Host + "/" + parts[0] + "/" + parts[1]
	for index := 2; index < len(parts); index++ {
		if parts[index] == "tree" && index+1 < len(parts) {
			if index+2 < len(parts) {
				subdir = strings.Join(parts[index+2:], "/")
			}
			ref = parts[index+1]
			return repo, subdir, ref, true
		}
	}
	if len(parts) > 2 {
		subdir = strings.Join(parts[2:], "/")
	}
	if strings.Contains(subdir, "..") {
		return "", "", "", false
	}
	return repo, subdir, ref, true
}

func (r *Runner) stageFile(source, dir string) error {
	if !strings.EqualFold(filepath.Ext(source), ".c") {
		return fmt.Errorf("%s: only single .c files and directories are supported", source)
	}
	data, err := r.ReadFile(source)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "poc.c"), data, 0o600)
}

// plan is what the guest builds and runs. name separates the PoC's own --help
// from a helper's.
type plan struct {
	command string
	run     string
	name    string
}

var (
	safeName    = regexp.MustCompile(`^[A-Za-z0-9._+-]+$`)
	compileLine = regexp.MustCompile(`^(gcc|cc|clang)\b`)
	outputFlag  = regexp.MustCompile(`(?:^|\s)-o\s+(\S+)`)
)

// buildPlan looks at repository files only; build scripts run inside the VM.
func buildPlan(dir string) (plan, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return plan{}, err
	}
	var sources, scripts []string
	hasMake, hasBuild, hasCompile := false, false, false
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		switch name {
		case "Makefile", "GNUmakefile":
			hasMake = true
		case "build.sh":
			hasBuild = true
		case "compile.sh":
			hasCompile = true
		}
		switch {
		case strings.EqualFold(filepath.Ext(name), ".c"):
			if !safeName.MatchString(name) {
				return plan{}, fmt.Errorf("unsafe source name %q", name)
			}
			sources = append(sources, name)
		case strings.EqualFold(filepath.Ext(name), ".py"):
			if safeName.MatchString(name) {
				scripts = append(scripts, name)
			}
		}
	}
	sort.Strings(sources)
	sort.Strings(scripts)

	switch {
	case hasMake:
		return plan{command: makeCommand(dir)}, nil
	case hasCompile:
		return plan{command: "sh compile.sh"}, nil
	case hasBuild:
		return plan{command: "sh build.sh"}, nil
	}

	if command, name := readmeCompile(dir, sources); command != "" {
		return plan{command: command, name: name}, nil
	}
	if len(sources) > 0 {
		return plan{
			command: "cc -std=gnu17 -O2 -pthread -o .kishirika-poc " + strings.Join(sources, " "),
			name:    ".kishirika-poc",
		}, nil
	}
	if len(scripts) > 0 {
		return plan{command: "true", run: "python3 " + scripts[0], name: scripts[0]}, nil
	}
	return plan{}, errors.New("no Makefile, build script, README compile line, Python or C source found")
}

var makeCC = regexp.MustCompile(`(?m)^CC\s*[:?]?=\s*([A-Za-z0-9_./+-]+)\s*$`)

// makeCommand pins the C dialect for old PoCs such as CVE-2024-1086, whose
// pre-C23 declarations a modern gcc rejects.
func makeCommand(dir string) string {
	for _, name := range []string{"Makefile", "GNUmakefile"} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if match := makeCC.FindSubmatch(raw); match != nil {
			return `make CC="` + string(match[1]) + ` -std=gnu17"`
		}
	}
	return "make"
}

// readmeCompile is the fallback for repos without a Makefile; the command
// still runs inside the VM.
func readmeCompile(dir string, sources []string) (string, string) {
	for _, readme := range []string{"README.md", "README", "readme.md"} {
		raw, err := os.ReadFile(filepath.Join(dir, readme))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "$"))
			if !compileLine.MatchString(line) || strings.ContainsAny(line, ";|&`<>") {
				continue
			}
			command := fixSourceName(dir, line, sources)
			name := ""
			if match := outputFlag.FindStringSubmatch(command); match != nil {
				name = match[1]
			}
			return command, name
		}
	}
	return "", ""
}

// fixSourceName fixes a stale README filename when there is one C source
// (Qualys says exploit.c, the tree says CVE-2022-2586.c).
func fixSourceName(dir, command string, sources []string) string {
	if len(sources) != 1 {
		return command
	}
	fields := strings.Fields(command)
	for index, field := range fields {
		if strings.EqualFold(filepath.Ext(field), ".c") {
			//nolint:gosec // field comes from the staged repo's build line.
			if _, err := os.Stat(filepath.Join(dir, field)); err != nil {
				fields[index] = sources[0]
			}
		}
	}
	return strings.Join(fields, " ")
}
