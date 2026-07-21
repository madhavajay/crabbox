# UTM Windows 11 ARM64 Provider

Provider id: `utm`

Aliases: `utm-windows`, `utm-win11`

Kind: SSH lease

Target: Windows native

Status: experimental

## Overview

The UTM provider runs disposable Windows 11 ARM64 VMs on an Apple Silicon Mac.
It clones a stopped prepared UTM VM, gives every clone a unique MAC address and
loopback SSH port, replaces the reusable template SSH credential with a
per-lease key, runs Crabbox's native-Windows bootstrap, and deletes the clone on
release.

UTM uses QEMU with Apple's Hypervisor.framework acceleration. This is separate
from the Lume and Apple VM providers, which use Apple's
`Virtualization.framework` and do not provide Windows guests.

The provider is direct and local. It does not use the coordinator.

## Host requirements

- Apple Silicon Mac (`darwin/arm64`).
- UTM 4.7.4 or newer.
- A logged-in graphical macOS session. UTM's scripting bridge does not work
  before login or from an SSH-only session.
- Permission for the Crabbox/terminal process to automate UTM when macOS asks.
- A stopped, dedicated Windows 11 ARM64 template and owner-only manifest.
- `git`, `ssh`, `ssh-keygen`, and `rsync` on the host, as reported by
  `crabbox doctor`.

Install UTM yourself through its official distribution or Homebrew:

```sh
brew install --cask utm
utmctl version
utmctl list
```

Crabbox checks UTM but does not silently install or update it.

## Capabilities

The first implementation supports:

- `warmup`, `run`, `status`, `list`, `ssh`, `stop`, and `cleanup`;
- key-only SSH;
- native-Windows Crabbox sync and command execution;
- exact-UUID ownership checks before deletion;
- one guarded force-stop/cold-start recovery when Windows fails to return after
  a warm-reset-style startup failure.

It does not yet advertise Crabbox desktop, browser, code-server, snapshots, or
pause/resume capabilities. UTM's GUI and Windows RDP remain available for
manual use, but are not part of the first provider contract.

## Configuration

```yaml
provider: utm
target: windows
windowsMode: normal
architecture: arm64

utm:
  cliPath: /Applications/UTM.app/Contents/MacOS/utmctl
  template: crabbox-windows-11-arm64
  user: crabbox
  workRoot: 'C:\crabbox'
  cpus: 6
  memoryMiB: 16384
  startupTimeout: 10m
  shutdownTimeout: 2m
  bootstrapKey: ~/.config/crabbox/utm/template_ed25519
  templateManifest: ~/.config/crabbox/utm/template.json
```

Host-control settings under `utm` are accepted only from trusted user config,
environment variables, or flags. Repository config cannot replace the template,
bootstrap key, manifest, UTM executable, or VM sizing.

Flags:

```text
--utm-cli
--utm-template
--utm-user
--utm-work-root
--utm-cpus
--utm-memory
--utm-startup-timeout
--utm-shutdown-timeout
--utm-bootstrap-key
--utm-template-manifest
```

Environment variables:

```text
CRABBOX_UTM_CLI
CRABBOX_UTM_TEMPLATE
CRABBOX_UTM_USER
CRABBOX_UTM_WORK_ROOT
CRABBOX_UTM_CPUS
CRABBOX_UTM_MEMORY
CRABBOX_UTM_STARTUP_TIMEOUT
CRABBOX_UTM_SHUTDOWN_TIMEOUT
CRABBOX_UTM_BOOTSTRAP_KEY
CRABBOX_UTM_TEMPLATE_MANIFEST
```

The bootstrap key and manifest are conventionally stored under the Crabbox user
config directory as `utm/template_ed25519` and `utm/template.json`. On macOS,
`os.UserConfigDir` normally resolves this root to `~/Library/Application
Support/crabbox`; explicit paths such as `~/.config/crabbox/utm/...` are also
supported and avoid ambiguity.

## Template requirements

The source VM must be stopped and dedicated to Crabbox cloning. Ordinary lease
operations never start or modify it.

Required VM configuration:

- UTM QEMU backend;
- `aarch64` architecture and `virt` machine;
- Hypervisor.framework acceleration enabled;
- UEFI, TPM, and Windows 11-compatible Secure Boot state;
- one non-removable NVMe system disk;
- one `virtio-ramfb` display;
- one `virtio-net-pci` network interface;
- no additional QEMU/QMP arguments;
- UTM directory sharing disabled;
- no installer or virtio ISO attached;
- ARM64 NetKVM, virtio-serial, and virtio-rng drivers;
- no `viogpudo` driver;
- Windows OpenSSH and its SFTP subsystem running automatically at boot;
- the configured local administrator accepting only the template bootstrap
  public key;
- password authentication disabled;
- no repository checkout, API credentials, or personal files.

`virtio-ramfb` is deliberate. The ARM64 `viogpudo` driver can produce a black
framebuffer after a cold boot. Use RDP for a high-resolution manual desktop.

A production template should be Sysprep-generalized. A manifest with
`generalized: false` produces a doctor warning and is intended only for
short-lived workgroup testing.

## Template manifest

The owner-only JSON manifest binds Crabbox configuration to one UTM source VM:

```json
{
  "schemaVersion": 1,
  "templateUUID": "11111111-2222-3333-4444-555555555555",
  "templateName": "crabbox-windows-11-arm64",
  "architecture": "arm64",
  "backend": "qemu",
  "machine": "virt",
  "display": "virtio-ramfb",
  "bootstrapHostKeySHA256": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "configurationSHA256": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "generalized": true,
  "diagnosticArgumentsRemoved": true,
  "removableMediaRemoved": true,
  "requiredDrivers": ["NetKVM", "vioserial", "viorng"],
  "forbiddenDrivers": ["viogpudo"]
}
```

Replace the placeholder host-key fingerprint and configuration digest with
values produced for the prepared template. During manual preparation, a
read-only doctor mismatch reports the actual canonical configuration digest for
auditing and insertion. Set manifest and private-key permissions to owner-only:

```sh
chmod 600 ~/.config/crabbox/utm/template.json
chmod 600 ~/.config/crabbox/utm/template_ed25519
```

The manifest is an operator assertion about guest drivers and generalization;
Crabbox also fingerprints and validates the contract-relevant host-visible UTM
settings through UTM's supported scripting API.

## Lifecycle and security

During acquisition, Crabbox:

1. verifies the host, UTM version, stopped source, manifest, key permissions,
   and VM configuration;
2. creates a per-lease SSH key and provisional local claim before cloning;
3. clones the source under a unique `crabbox-...` name and reconciles the new
   UUID from inventory;
4. uses UTM's public scripting configuration API—not direct plist edits—to set
   a random MAC, CPU/memory, QEMU emulated networking, a unique `127.0.0.1`
   SSH forward, no directory share, and no additional QEMU arguments;
5. starts the clone and verifies the template Ed25519 SSH host-key fingerprint;
6. uploads the existing Crabbox Windows bootstrap through SFTP, removes the
   reusable template key, and installs the per-lease key;
7. rotates the Ed25519 SSH host key and writes a lease-specific known-hosts
   file;
8. returns the ready Windows SSH lease.

No guest-agent command is required. Current virtio-win media does not provide a
usable ARM64 QEMU Guest Agent, so the provider does not use `utmctl exec`,
`utmctl file`, or `utmctl ip-address`.

Release and cleanup require an exact local claim bound to the immutable UTM
UUID. A `crabbox-` name prefix alone is never ownership proof. If clone outcome
cannot be reconciled, Crabbox retains the provisional claim and key and requires
manual UUID reconciliation instead of retrying or deleting by name. Unclaimed
UTM VMs and the source template are not deleted.

## Quick start

First run the non-mutating preflight:

```sh
crabbox doctor --provider utm --json
```

Then create and use a lease:

```sh
crabbox warmup --provider utm --slug windows-arm-test
crabbox status --provider utm --id windows-arm-test
crabbox run --provider utm --id windows-arm-test -- powershell -NoProfile -Command '$PSVersionTable.OS'
crabbox ssh --provider utm --id windows-arm-test
crabbox stop --provider utm windows-arm-test
```

A one-shot run clones, executes, and deletes automatically:

```sh
crabbox run --provider utm -- cmd.exe /c ver
```

After configuring the trusted UTM environment variables, the destructive live
smoke validates doctor, clone, sync, Windows execution, exact cleanup, and
source-template preservation:

```sh
CRABBOX_BIN=./bin/crabbox scripts/live-utm-smoke.sh --dry-run
CRABBOX_LIVE=1 CRABBOX_BIN=./bin/crabbox scripts/live-utm-smoke.sh
```

## Media and dependency policy

The runtime consumes a prepared template; it does not install Windows during
`run` or `warmup`.

For template preparation, the preferred stable-media path is:

```sh
crabbox image download --provider utm --language English --output ~/Downloads
```

This invokes an operator-installed, exact-version-gated `wisodown` subprocess
to acquire Microsoft's completed Windows 11 ARM64 ISO, verifies the staged
result, and reports its SHA-256. An existing official ISO remains supported and
is required when automatic acquisition is unavailable. CrystalFetch remains an
external option for UUP, Insider, historical, or custom builds. See
[`crabbox image download`](../commands/image.md#download) for installation,
license, and integrity details.

Crabbox does not bundle UTM, Windows installation media, `wisodown`,
CrystalFetch, or a Windows license. Windows licensing and activation remain the
user's responsibility.

## Known limitations

- UTM scripting requires a logged-in macOS desktop session.
- UTM 4.7.4 has text-only inventory and clone emits no UUID, so Crabbox performs
  guarded before/after reconciliation.
- Windows ARM warm restarts may freeze at `Start boot option`; see
  <https://github.com/utmapp/UTM/issues/7648>. Crabbox prefers cold lifecycle
  transitions and performs at most one guarded cold-start recovery.
- No QEMU Guest Agent is required or currently used.
- The reliable UTM console is low resolution. RDP is the recommended manual
  high-resolution route.
- Desktop automation is not advertised in the first release.

## Troubleshooting

### Doctor reports Automation or scripting failure

Run these commands from the logged-in desktop session:

```sh
utmctl version
utmctl list
```

Approve UTM automation when macOS prompts. Crabbox cannot grant TCC permission
for itself.

### Template must be stopped

Shut Windows down and verify:

```sh
utmctl status <template-name-or-uuid>
```

The result must be `stopped` before cloning.

### SSH never becomes ready

Check that the template starts OpenSSH and SFTP automatically, its manifest
contains the correct Ed25519 host-key fingerprint, and the template public key
matches `bootstrapKey.pub`. Crabbox may attempt one exact-UUID cold recovery;
it will not kill unrelated UTM or QEMU processes.

### Cleanup refuses a VM

This is intentional when the exact claim/UUID binding is absent. Reconcile the
provisional claim with the UTM UUID manually; do not rename or delete an
unrelated VM based on a Crabbox-looking name.
