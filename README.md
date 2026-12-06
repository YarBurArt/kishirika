# kishirika

Go rewrite of KernelVulnAuditP, which checks whether public kernel exploits actually work on a host. This build is only the hardening half: kernel parameters from procfs and SELinux booleans from selinuxfs, checked against a baseline embedded in the binary.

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

for now just checks Kernel parameters and SELinux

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
  -r, --run-poc PATH|URL build and run one PoC in a virtme-ng microVM
      --poc-args ARGS    arguments passed to the PoC binary
      --poc-kernel KERN  boot vng with KERN (e.g. v5.11) instead of the host kernel
      --poc-log PATH     write the full PoC log to a new file (mode 0600)
  -h, --help             show this help
```

## Running a PoC

`--run-poc` copies or clones the source into a temp dir and builds it inside a `virtme-ng` microVM. It understands a `Makefile`, `compile.sh`, `build.sh`, a compile line in the README, a Python script, or root-level `*.c` files. The build and sysctl replay run as root; the PoC itself runs as `nobody`. The VM boots the host kernel unless you pass `--poc-kernel` with another vng kernel. A GitHub `tree` URL picks one PoC from a monorepo.

The report gives a verdict (`ran-clean`, `reproduced`, `failed`, `timeout`, `infra-error`), the reason, log tails and any differences between host and guest parameters. `--poc-log` keeps the full logs. vng hides the boot console, so a VM that dies after the PoC starts is reported as `reproduced (kernel-crash)`.

If the PoC prints `Usage:` or `--help`, the run is `failed (incorrect-params)`: the binary printed help instead of running. Pass the arguments it needs with `--poc-args`, for example `--poc-args "spray --count 4"`.

`ran-clean` means the PoC finished; it does not mean the host is safe. The PoC's own `VULNERABLE`/`PATCHED` text decides the result when it prints one. Otherwise a run counts as vulnerable when it prints `uid=0` or `root@`, changes a sensitive file (`/etc/passwd`, `/etc/shadow`, SUID binaries, `modprobe_path`), leaves an empty root password or setuid helper, or crashes the kernel. kishirika exits `0` for not vulnerable, `1` for vulnerable, `2` for inconclusive or infrastructure errors, and `3` for an unsupported host.

The guest can read the host root filesystem read-only, so this isolates execution, not data. PoCs that need a GPU, network, or a toolchain other than C/Python will not run.

The checks are tested against a fake `host.Reader`; run `go test ./...`.

## TODO

- CVE lookup for the running kernel and PoC search
- TUI and reports
- Filters by family and severity
- Policy modules (`unconfined`, `permissivedomains`)

## Public data from

- https://github.com/CISOfy/lynis
- https://github.com/fedora-selinux/selinux-playbooks
