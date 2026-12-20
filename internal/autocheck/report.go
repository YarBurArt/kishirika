package autocheck

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"
)

// SchemaVersion mirrors internal/report's JSON contract version.
const SchemaVersion = 1

type jsonReport struct {
	SchemaVersion int       `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	Report        Report    `json:"report"`
	Summary       Summary   `json:"summary"`
}

func Text(w io.Writer, rep Report) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fields := [...]struct{ label, value string }{
		{"kernel", rep.Kernel},
		{"base version", rep.Base},
		{"built", stamp(rep.BuildDate)},
		{"nvd", valueOr(rep.NVDStatus, "ok")},
		{"osv", valueOr(rep.OSVStatus, "ok")},
		{"kev", kevLine(rep)},
	}
	for _, f := range fields {
		if f.value != "" {
			fmt.Fprintf(tw, "%s\t%s\n", f.label, f.value)
		}
	}
	fmt.Fprintln(tw)
	if err := tw.Flush(); err != nil {
		return err
	}

	s := rep.Summary()
	fmt.Fprintf(w, "CVEs matched: %d (%d in KEV)\n", s.CVEs, s.InKEV)
	for _, cve := range rep.CVEs {
		if cve.Severity.Rank() < rep.minSeverity.Rank() {
			continue
		}
		line := fmt.Sprintf("  %s %s", cve.ID, cve.Severity)
		if cve.CVSS != nil {
			line += fmt.Sprintf(" CVSS:%.1f", *cve.CVSS)
		}
		if cve.InKEV {
			line += " [KEV]"
			if cve.Ransomware {
				line += " [ransomware]"
			}
		}
		if len(rep.PoCs[cve.ID]) > 0 {
			line += fmt.Sprintf(" PoCs:%d", len(rep.PoCs[cve.ID]))
		}
		fmt.Fprintln(w, line)
		for _, poc := range rep.PoCs[cve.ID] {
			link := poc.URL
			if link == "" {
				link = "https://github.com/" + poc.Repo
			}
			fmt.Fprintf(w, "    link %s\n", link)
		}
		if len(rep.Runs) > 0 {
			for _, run := range rep.Runs {
				if run.CVE != cve.ID {
					continue
				}
				if run.Skipped != "" {
					fmt.Fprintf(w, "    - %s: skipped (%s)\n", run.PoC.Repo, run.Skipped)
				} else {
					fmt.Fprintf(w, "    - %s: %s (%s) %s\n", run.PoC.Repo, run.Outcome.Verdict, valueOr(run.Outcome.Vulnerability, "inconclusive"), run.Outcome.Reason)
				}
			}
		}
	}
	if rep.ExecNote != "" {
		fmt.Fprintln(w, rep.ExecNote)
	}
	fmt.Fprintf(w, "summary: %d CVEs, %d in KEV, %d with PoC, %d runs, %d reproduced, %d vulnerable, %d failed, %d inconclusive\n",
		s.CVEs, s.InKEV, s.WithPoC, s.Runs, s.Reproduced, s.Vulnerable, s.Failed, s.Inconcl)
	return nil
}

func JSON(w io.Writer, rep Report, now time.Time) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonReport{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   now.UTC(),
		Report:        rep,
		Summary:       rep.Summary(),
	})
}

func kevLine(rep Report) string {
	if rep.KEVStatus != "" {
		return rep.KEVStatus
	}
	return fmt.Sprintf("%d kernel entries", rep.KEVKernel)
}

func stamp(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.Format("2006-01-02 15:04:05 MST")
}
