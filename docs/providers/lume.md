# Lume Provider

Base: Lume user + Remote Login; installer locks auth/pins host key.

Packaged: set `tag="v$(crabbox --version)"`; fetch
`install-macos-lume-image-hooks.sh`, `macos-lume-firstboot.sh`,
`macos-lume-firstboot-launchdaemon.plist`, and
`macos-cua-driver-launchagent.plist` from
`https://raw.githubusercontent.com/openclaw/crabbox/$tag/scripts/`. Copy/run in
base; stop it. No `main`/`latest`.

Defaults: `lume`; base `crabbox-macos-golden`; storage; user `lume`; root
`/Users/lume/crabbox`. Optional `lume.cpus` and `lume.memory` resize each stopped
clone before boot; zero/empty inherits the base. Flags: `--lume-cpus`,
`--lume-memory`. Environment: `CRABBOX_LUME_CPUS`, `CRABBOX_LUME_MEMORY`.

Trusted config, `CRABBOX_LUME_*`, flags. Repo cannot set host, base, storage,
bootstrap user, shared host, or clone sizing. Lume's unlisted `ephemeral` storage
is unsupported.

Clone/start; SSH; run; clean; destroy; confirm absent. Crabbox pins a durable
marker in each storage root. Missing or changed storage identity retains lease
claims and keys for fail-closed recovery.

## Managed shared sessions

Set trusted `lume.sharedHost`, `CRABBOX_LUME_SHARED_HOST`, or
`--lume-shared-host` to a running dedicated Lume lease ID or slug. New logical
leases reuse that VM without cloning or consuming another macOS guest slot.
Each session gets a distinct claim, SSH key, and
`<workRoot>/<lease-id>/<repo>` tree. Releasing it revokes only that key and
removes only that tree. Crabbox refuses to stop the dedicated host while any
shared session remains.

Shared sessions are cooperative concurrency, not security isolation: they use
the same macOS account, home, keychain, caches, TCC grants, and GUI. Use separate
DerivedData paths for simultaneous builds and treat one VM as one GUI slot.

## Native VNC

Lume keeps a passworded VNC listener on host loopback. Running
`crabbox vnc --id <lease> --open` resolves that provider-owned endpoint without
guest desktop provisioning or an SSH tunnel. Diagnostic output omits the
password; Lume still does not advertise Crabbox browser, screenshot, or WebVNC
capabilities.
