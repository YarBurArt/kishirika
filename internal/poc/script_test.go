package poc

import (
	"strings"
	"testing"
)

func TestBootArgs(t *testing.T) {
	cases := map[string]struct {
		raw  string
		want []string
	}{
		"hardening":  {"root=UUID=x ro mitigations=auto slab_nomerge console=ttyS0", []string{"mitigations=auto", "slab_nomerge"}},
		"bare flag":  {"nosmt", []string{"nosmt"}},
		"duplicate":  {"mitigations=auto mitigations=auto", []string{"mitigations=auto"}},
		"empty":      {"", nil},
		"non kernel": {"quiet rhgb BOOT_IMAGE=/vmlinuz", nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := bootArgs(tc.raw)
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("bootArgs(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestSysctlWrite(t *testing.T) {
	line, ok := sysctlWrite("kernel.kptr_restrict", "2")
	if !ok || !strings.Contains(line, "/proc/sys/kernel/kptr_restrict") {
		t.Fatalf("line = %q, ok = %v", line, ok)
	}
	quoted, ok := sysctlWrite("kernel.kptr_restrict", "a'b")
	if !ok || !strings.Contains(quoted, `'a'\''b'`) {
		t.Fatalf("quoted = %q", quoted)
	}
	for _, key := range []string{"bad key", "a..b", ".hidden"} {
		if _, ok := sysctlWrite(key, "1"); ok {
			t.Fatalf("key %q was accepted", key)
		}
	}
}

func TestGuestScript(t *testing.T) {
	host := Snapshot{
		Sysctls: map[string]string{"kernel.kptr_restrict": "2"},
	}
	script := guestScript(plan{command: "make"}, "cafe", host, "--count 5")
	for _, want := range []string{
		"KISHIRIKA_GUEST_KERNEL",
		"KISHIRIKA_GUEST_UID",
		"KISHIRIKA_RUN_UID",
		"KISHIRIKA_GUEST_CMDLINE",
		"printf '%s' '2' > /proc/sys/kernel/kptr_restrict",
		"KISHIRIKA_GUEST_SYSCTL=kernel.kptr_restrict=",
		"KISHIRIKA_START",
		"make",
		"KISHIRIKA_BUILD_END=",
		"KISHIRIKA_POC_START",
		"KISHIRIKA_POST_ROOT=",
		"KISHIRIKA_FS_CHANGED=%s",

		"$kishirika_cmd --count 5",
		"KISHIRIKA_DMESG_START",
		"dmesg 2>/dev/null | tail -n 80",
		"KISHIRIKA_RESULT=cafe=",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "@KISHIRIKA_") {
		t.Fatalf("script has an unreplaced placeholder:\n%s", script)
	}
}

func TestGuestScriptPython(t *testing.T) {
	script := guestScript(plan{command: "true", run: "python3 exploit.py", name: "exploit.py"}, "cafe", Snapshot{}, "")
	for _, want := range []string{`kishirika_cmd="python3 exploit.py"`, `KISHIRIKA_POC_NAME=exploit.py`} {
		if !strings.Contains(script, want) {
			t.Fatalf("script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "@KISHIRIKA_") {
		t.Fatalf("script has an unreplaced placeholder:\n%s", script)
	}
}

func TestParseGuest(t *testing.T) {
	console := strings.Join([]string{
		"KISHIRIKA_GUEST_KERNEL=6.1",
		"KISHIRIKA_GUEST_UID=0",
		"KISHIRIKA_GUEST_CMDLINE=console=ttyS0 virtme_x=1",
		"KISHIRIKA_GUEST_SYSCTL=bad",
		"KISHIRIKA_GUEST_SYSCTL=vm.swappiness=10",
		"KISHIRIKA_POC_NAME=poc",
		"KISHIRIKA_RUN_UID=65534",
		"KISHIRIKA_START",
		"KISHIRIKA_BUILD_START",
		"cc: error",
		"KISHIRIKA_BUILD_END=2",
		"KISHIRIKA_POC_START",
		"segfault",
		"KISHIRIKA_POC_END=3",
		"KISHIRIKA_POST_ROOT=1",
		"KISHIRIKA_FS_CHANGED=%s",
		"$kishirika_cmd --count 5",
		"KISHIRIKA_DMESG_START",
		"Oops: from dmesg",
		"KISHIRIKA_DMESG_END",
		"KISHIRIKA_RESULT=other=0",
		"KISHIRIKA_RESULT=cafe=3",
		"noise",
	}, "\n")
	guest := parseGuest([]byte(console), "cafe")
	if guest.snapshot.Kernel != "6.1" || guest.snapshot.UID != "0" || guest.pocName != "poc" || guest.runUID != "65534" || !guest.postRoot || len(guest.fsChanged) != 1 {
		t.Fatalf("snapshot = %+v", guest.snapshot)
	}
	if guest.snapshot.Sysctls["vm.swappiness"] != "10" || len(guest.snapshot.Sysctls) != 1 {
		t.Fatalf("sysctls = %+v", guest.snapshot.Sysctls)
	}
	if !guest.sawStart || guest.buildRC == nil || *guest.buildRC != 2 {
		t.Fatalf("guest = %+v", guest)
	}
	if guest.pocRC == nil || *guest.pocRC != 3 || guest.resultRC == nil || *guest.resultRC != 3 {
		t.Fatalf("guest = %+v", guest)
	}
	if !strings.Contains(guest.buildLog, "cc: error") || !strings.Contains(guest.pocLog, "segfault") {
		t.Fatalf("logs = %+v", guest)
	}
	if !strings.Contains(guest.kernelLog, "Oops: from dmesg") {
		t.Fatalf("kernel log = %q", guest.kernelLog)
	}
}

func TestParseGuestEdgeCases(t *testing.T) {
	guest := parseGuest([]byte("KISHIRIKA_BUILD_END=nope\nKISHIRIKA_RESULT=cafe=nope\nKISHIRIKA_NO_BINARY\n"), "cafe")
	if guest.buildRC != nil || guest.resultRC != nil || !guest.noBinary || guest.sawStart {
		t.Fatalf("guest = %+v", guest)
	}
	if guest := parseGuest([]byte("KISHIRIKA_GUEST_SYSCTL=x=1"), "cafe"); guest.snapshot.Sysctls["x"] != "1" {
		t.Fatalf("sysctls = %+v", guest.snapshot.Sysctls)
	}
}

func TestParseCmdline(t *testing.T) {
	got := parseCmdline("root=UUID=x ro mitigations=auto =broken")
	if got["root"] != "UUID=x" || got["ro"] != "" || got["mitigations"] != "auto" {
		t.Fatalf("cmdline = %+v", got)
	}
	if _, ok := got[""]; ok {
		t.Fatal("empty key was kept")
	}
}

func TestDiffCmdline(t *testing.T) {
	changes := diffCmdline(
		"BOOT_IMAGE=/vmlinuz root=UUID=x ro mitigations=auto kptr=1",
		"console=ttyS0 virtme_hostname=x mitigations=auto kptr=2",
	)
	want := map[string]Change{
		"BOOT_IMAGE":      {Key: "BOOT_IMAGE", Host: "/vmlinuz", Expected: true},
		"root":            {Key: "root", Host: "UUID=x", Expected: true},
		"ro":              {Key: "ro", Expected: true},
		"console":         {Key: "console", Guest: "ttyS0", VMOnly: true, Expected: true},
		"virtme_hostname": {Key: "virtme_hostname", Guest: "x", VMOnly: true, Expected: true},
		"kptr":            {Key: "kptr", Host: "1", Guest: "2", Changed: true},
	}
	if len(changes) != len(want) {
		t.Fatalf("changes = %+v", changes)
	}
	for _, change := range changes {
		expected, ok := want[change.Key]
		if !ok || change != expected {
			t.Fatalf("change %+v, want %+v", change, expected)
		}
	}
}

func TestDiffSysctl(t *testing.T) {
	changes := diffSysctl(
		map[string]string{"a": "1", "b": "2", "c": "3"},
		map[string]string{"a": "1\n", "b": "9", "d": "4"},
	)
	want := map[string]Change{
		"b": {Key: "b", Host: "2", Guest: "9", Changed: true},
		"c": {Key: "c", Host: "3"},
		"d": {Key: "d", Guest: "4"},
	}
	if len(changes) != len(want) {
		t.Fatalf("changes = %+v", changes)
	}
	for _, change := range changes {
		expected, ok := want[change.Key]
		if !ok || change != expected {
			t.Fatalf("change %+v, want %+v", change, expected)
		}
	}
}

func TestParamDiffUnexpected(t *testing.T) {
	diff := ParamDiff{
		Cmdline: []Change{{Key: "a", Expected: true}, {Key: "b"}},
		Sysctl:  []Change{{Key: "c"}},
	}
	if got := diff.Unexpected(); got != 2 {
		t.Fatalf("Unexpected = %d", got)
	}
}

func TestDiffSnapshots(t *testing.T) {
	diff := diffSnapshots(
		Snapshot{Kernel: "6.1", Cmdline: "mitigations=auto", Sysctls: map[string]string{"a": "1"}},
		Snapshot{Kernel: "6.2", Cmdline: "mitigations=auto virtme_x=1", Sysctls: map[string]string{"a": "2"}},
	)
	if diff.Kernel != "6.2" || len(diff.Cmdline) != 1 || len(diff.Sysctl) != 1 {
		t.Fatalf("diff = %+v", diff)
	}
}
