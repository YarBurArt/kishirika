package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"text/tabwriter"
	"time"

	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/host"
)

// SchemaVersion is the JSON contract; bump it on any breaking change.
const SchemaVersion = 1

type Options struct {
	ToolVersion string
	Verbose     bool
	Now         time.Time
	// MinSeverity hides findings below this level from the text report.
	// Empty means info. JSON is never filtered, so the machine output stays
	// the same.
	MinSeverity check.Severity
	// Families restricts the text report to these family names (empty = all).
	Families []string
}

// HiddenCount reports how many findings the filters hide from the text report.
func HiddenCount(res check.Result, opt Options) int {
	hidden := 0
	for _, fam := range res.Families {
		for _, f := range fam.Findings {
			if !visible(f, opt) {
				hidden++
			}
		}
	}
	return hidden
}

func visible(f check.Finding, opt Options) bool {
	if len(opt.Families) > 0 && !slices.Contains(opt.Families, f.Family) {
		return false
	}
	return f.Severity.Rank() >= opt.MinSeverity.Rank()
}

type jsonResult struct {
	SchemaVersion int             `json:"schema_version"`
	ToolVersion   string          `json:"tool_version"`
	GeneratedAt   time.Time       `json:"generated_at"`
	Host          host.Info       `json:"host"`
	Summary       check.Counts    `json:"summary"`
	Families      []check.Family  `json:"families"`
	Checks        []check.Finding `json:"checks"`
}

func Text(w io.Writer, res check.Result, info host.Info, opt Options) error {
	if err := hostBlock(w, info); err != nil {
		return err
	}

	printed := false
	for _, fam := range res.Families {
		if len(opt.Families) > 0 && !slices.Contains(opt.Families, fam.Name) {
			continue
		}
		listed := shown(fam.Findings, opt)
		if !fam.Ran || len(listed) == 0 {
			continue
		}
		if printed {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, fam.Name)
		printed = true

		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, f := range listed {
			if f.Status == check.Skip {
				target := f.Key
				if f.Actual != "" {
					target += " = " + f.Actual
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n",
					upper(f.Status), f.Severity, target, f.Reason)
				continue
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s = %s\twant %s\n",
				upper(f.Status), f.Severity, f.Key, f.Actual, f.Expect)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	if printed {
		fmt.Fprintln(w)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, fam := range res.Families {
		if len(opt.Families) > 0 && !slices.Contains(opt.Families, fam.Name) {
			continue
		}
		fmt.Fprintf(tw, "%s:\t%s\n", fam.Name, summary(fam))
	}
	return tw.Flush()
}

func JSON(w io.Writer, res check.Result, info host.Info, opt Options) error {
	out := jsonResult{
		SchemaVersion: SchemaVersion,
		ToolVersion:   opt.ToolVersion,
		GeneratedAt:   opt.Now.UTC(),
		Host:          info,
		Summary:       res.Counts(),
		Families:      res.Families,
		Checks:        res.Findings(),
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// tabwriter holds the values in one column; the version string and cmdline stay
// in --json where they can run to their full length.
func hostBlock(w io.Writer, info host.Info) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fields := [...]struct{ label, value string }{
		{"host", info.Hostname},
		{"os", info.Distro},
		{"kernel", info.Kernel},
		{"arch", info.Arch},
		{"built", stamp(info.BuildDate)},
		{"selinux", info.SELinux.String()},
	}

	for _, field := range fields {
		if field.value != "" {
			fmt.Fprintf(tw, "%s	%s\n", field.label, field.value)
		}
	}
	fmt.Fprintln(tw)
	return tw.Flush()
}

func stamp(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.Format("2006-01-02 15:04:05 MST")
}

func shown(findings []check.Finding, opt Options) []check.Finding {
	out := make([]check.Finding, 0, len(findings))
	for _, f := range findings {
		if !visible(f, opt) {
			continue
		}
		if opt.Verbose || f.Status == check.Fail {
			out = append(out, f)
		}
	}
	check.SortFindings(out)
	return out
}

func summary(fam check.Family) string {
	if !fam.Ran {
		return "not checked (" + fam.Reason + ")"
	}
	var counts check.Counts
	for _, f := range fam.Findings {
		counts.Add(f)
	}
	return fmt.Sprintf("%d pass, %d fail, %d skip",
		counts.Pass, counts.Fail, counts.Skip)
}

func upper(s check.Status) string {
	switch s {
	case check.Pass:
		return "PASS"
	case check.Fail:
		return "FAIL"
	case check.Skip:
		return "SKIP"
	}
	return string(s)
}
