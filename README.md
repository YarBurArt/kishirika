# kishirika

Go rewrite of KernelVulnAuditP, which checks whether public kernel exploits actually work on a host. It checks kernel parameters from procfs and SELinux booleans, policy modules and state from selinuxfs against a baseline embedded in the binary, and `-a` looks the kernel up in OSV, NVD and CISA KEV, searches for PoCs and runs them in a microVM.

Every run also stamps the report with the host: distro, kernel release, architecture, boot cmdline, SELinux mode and the kernel build date. The build date comes from the version string the running kernel carries; when the builder left no date in it, it falls back to the release changelog on cdn.kernel.org.

The hardening checks are read-only and need no root, config file or database. `--run-poc` is the one exception: it boots a microVM and can write an optional log file.

## Requirements

- Go 1.27 or newer to build
- Linux with procfs, plus selinuxfs for the SELinux checks
- For `--run-poc`: KVM (`/dev/kvm`), `virtme-ng`/`vng`, QEMU, `git`, and a C toolchain visible inside the guest

## Installation

With Nix, the flake builds the tool from source:

```bash
nix run github:YarBurArt/kishirika -- --json        # run once
nix profile add github:YarBurArt/kishirika          # install for the user
nix build github:YarBurArt/kishirika && ./result/bin/kishirika
```

Inside a clone, `nix build` and `nix develop` work the same way.

From source:

```bash
git clone https://github.com/YarBurArt/kishirika.git
cd kishirika
go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/kishirika ./cmd/kishirika
```

Or build and install with make:

```bash
make install                           # /usr/local/bin/kishirika
PREFIX=$HOME/.local make install       # per-user install
```

`make install` runs the same Go build and copies the binary to `$(PREFIX)/bin`.

The check tables are compiled in from `internal/baseline/data/*.json`: run `go generate ./...` after editing them, and CI fails on a stale `data_gen.go`.

## Usage

```bash
$ kishirika --help
kishirika - checks the practical functionality of Linux kernel exploits

Hardening checks cover kernel parameters and SELinux booleans/policies;
-a adds a CVE lookup by kernel version and PoC runs.

- Run both checks (default):
  kishirika

- Kernel parameters only:
  kishirika --sysctl

- SELinux booleans only:
  kishirika --selinux

- Print passing checks too:
  kishirika -v

- Machine-readable output:
  kishirika --json

- Full auto-check: CVE lookup (OSV + NVD + CISA KEV), PoC search, PoC runs:
  kishirika -a
  kishirika -a --json
  NVD_API_KEY=... GITHUB_TOKEN=... kishirika -a --poc-kernel v6.1

- Interactive TUI dashboard (Bubble Tea): hardening findings browser,
  live auto-check pipeline with CVE/PoC panels, filter toggles. `q`/`esc`
  cancel a running check without leaving the app (partial results are kept),
  or leave the auto-check tab; `ctrl+c` quits. Select a CVE and press `c` to
  copy its PoC/reference links to the clipboard (OSC 52), or `e` to write
  every found link to `kishirika-links.txt`. `--poc-kernel` also overrides
  the CVE lookup version, so an older kernel with many known CVEs can be
  tested from a newer host:
  kishirika -t
  kishirika -t --poc-kernel v5.11

- Save the report to a file as well:
  kishirika -o report.txt
  kishirika -a --json -o report.json

- Hide findings below a severity, or one family (display only; exit codes
  and --json always use the full result):
  kishirika --min-severity high
  kishirika --family sysctl

- Run one PoC in a microVM on the running kernel:
  kishirika --run-poc ./path/to/repo
  kishirika --run-poc https://github.com/owner/repo --poc-args "--count 4" --poc-log poc.json
  kishirika --run-poc ./repo --poc-kernel v5.11

Flags:
  -c, --check-hardening  kernel parameters and SELinux booleans (default)
  -p, --sysctl           kernel parameters only
  -e, --selinux          SELinux booleans only
  -v, --verbose          print passing checks
      --json             machine-readable output
  -a, --auto-check       CVE lookup by kernel version, PoC search and runs
  -t, --tui              interactive TUI dashboard (see above)
  -o, --report PATH      also write the report to PATH (mode 0600)
      --min-severity LVL hide findings below info|low|medium|high|critical
      --family NAME      hardening family only: sysctl or selinux (repeatable)
  -r, --run-poc PATH|URL build and run one PoC in a virtme-ng microVM
      --poc-args ARGS    arguments passed to the PoC binary
      --poc-kernel KERN  look up KERN's CVEs and boot vng with it (e.g. v5.11)
      --poc-log PATH     write the full PoC log to a new file (mode 0600)
  -h, --help             show this help
```

## Auto-check (`-a`)

`-a` is a standalone mode. It reduces the running kernel to its numeric version (`6.8.0-45-generic` → `6.8.0`) and asks OSV which CVEs affect that version. OSV evaluates the kernel CNA branch ranges server-side, so bare `linux_kernel:*` entries and start-only ranges (no end bound) in NVD's CPE data do not flag long-fixed CVEs on every newer kernel. The NVD CPE query (`cpe:2.3:o:linux:linux_kernel:<version>:*`, with local range evaluation) supplies CVSS/severity metadata for the OSV matches and is the fallback if OSV is unreachable. Results are annotated with CISA KEV (`in KEV`, ransomware) when the CVE is in the catalog; KEV entries with no OSV match are not listed. Matching is by version only, and distro kernels backport fixes, so a match does not prove the running kernel is vulnerable. The PoC runs are what test that.

`--poc-kernel KERN` (for example `v5.11`) overrides both the version used for the CVE lookup and the kernel vng boots, so an older kernel cached in vng can be audited from a newer host. `--min-severity` only hides rows from the text report and the TUI CVE list; JSON, PoC search, PoC runs and exit codes always use the full result.

Every matched CVE is checked for public PoCs: NVD exploit-tagged references first (GitHub repos and raw `.c` files, no search cost), then GitHub search for the rest. A candidate is only kept when its URL contains the CVE id (case-insensitive), so commit/advisory links to unrelated repos are not treated as exploits. There is no search cap, so a full sweep of hundreds of CVEs takes a while at GitHub's rate limit (`GITHUB_TOKEN` helps; progress streams live and Ctrl-C stops cleanly). Candidates run in the same virtme-ng microVMs as `--run-poc`, up to 4 at once, capped at 3 PoCs per CVE and 8 total runs. Progress and per-run status go to stderr; the report goes to stdout, or to a file with `-o`. Exit code `1` means a matched CVE is in KEV or a PoC reproduced.

Rate limits: NVD allows ~5 requests/30 s without a key. Set `NVD_API_KEY` (and optionally `NVD_MIN_INTERVAL`, in seconds) to go faster; `GITHUB_TOKEN`/`GH_TOKEN` does the same for GitHub search.

The SELinux checks also cover policy modules: `policy.unconfined` fails when the `unconfined` module is loaded (`semodule --list-modules`), and `policy.permissive_domains` fails when any domain is permissive (`semanage permissive -l`). Missing tools degrade to `skip`.

## Running a PoC

`--run-poc` copies or clones the source into a temp dir and builds it inside a `virtme-ng` microVM. It understands a `Makefile`, `compile.sh`, `build.sh`, a compile line in the README, a Python script, or root-level `*.c` files. The build and sysctl replay run as root; the PoC itself runs as `nobody`. The VM boots the host kernel unless you pass `--poc-kernel` with another vng kernel. A GitHub `tree` URL picks one PoC from a monorepo.

The report gives a verdict (`ran-clean`, `reproduced`, `failed`, `timeout`, `infra-error`), the reason, log tails and any differences between host and guest parameters. `--poc-log` keeps the full logs. vng hides the boot console, so a VM that dies after the PoC starts is reported as `reproduced (kernel-crash)`.

If the PoC prints `Usage:` or `--help`, the run is `failed (incorrect-params)`: the binary printed help instead of running. Pass the arguments it needs with `--poc-args`, for example `--poc-args "spray --count 4"`.

`ran-clean` means the PoC finished; it does not mean the host is safe. The PoC's own `VULNERABLE`/`PATCHED` text decides the result when it prints one. Otherwise a run counts as vulnerable when it prints `uid=0` or `root@`, changes a sensitive file (`/etc/passwd`, `/etc/shadow`, SUID binaries, `modprobe_path`), leaves an empty root password or setuid helper, or crashes the kernel. kishirika exits `0` for not vulnerable, `1` for vulnerable, `2` for inconclusive or infrastructure errors, and `3` for an unsupported host.

The guest can read the host root filesystem read-only, so this isolates execution, not data. PoCs that need a GPU, network, or a toolchain other than C/Python will not run.

The checks are tested against a fake `host.Reader`; run `go test ./...`.

## Public data from

- https://github.com/CISOfy/lynis
- https://github.com/fedora-selinux/selinux-playbooks
