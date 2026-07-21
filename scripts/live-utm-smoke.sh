#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Run the destructive opt-in UTM Windows 11 ARM64 lifecycle smoke.

The smoke validates doctor, clones one disposable lease, syncs the current
repository, executes a Windows command, releases the exact lease, and reruns
doctor to prove the stopped source template remains intact.

Usage:
  scripts/live-utm-smoke.sh
  scripts/live-utm-smoke.sh --dry-run
  scripts/live-utm-smoke.sh --help

Environment:
  CRABBOX_LIVE=1                 required destructive mutation gate
  CRABBOX_BIN                    Crabbox binary (default: ./bin/crabbox)
  CRABBOX_UTM_CLI                utmctl path (optional)
  CRABBOX_UTM_TEMPLATE           stopped template name or UUID
  CRABBOX_UTM_BOOTSTRAP_KEY      owner-only template SSH private key
  CRABBOX_UTM_TEMPLATE_MANIFEST  owner-only template manifest
  CRABBOX_UTM_STARTUP_TIMEOUT    startup timeout (optional; default: 10m)

Run this only from a logged-in Apple Silicon macOS desktop session. It creates
and deletes a UTM VM. The source template is never intentionally started.
EOF
}

if [[ "$#" -gt 1 ]]; then
  echo "live UTM smoke accepts at most one argument" >&2
  usage >&2
  exit 2
fi

mode="live"
case "${1:-}" in
  "") ;;
  -h|--help)
    usage
    exit 0
    ;;
  --dry-run)
    mode="dry-run"
    ;;
  *)
    echo "unknown argument: $1" >&2
    usage >&2
    exit 2
    ;;
esac

bin="${CRABBOX_BIN:-./bin/crabbox}"
slug="utm-live-smoke-$(date +%Y%m%d%H%M%S)-$$"
cleanup_armed=0

cleanup() {
  if [[ "$cleanup_armed" -eq 1 && -x "$bin" ]]; then
    "$bin" stop --provider utm --id "$slug" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

run_capture() {
  local description="$1"
  shift
  local output status
  set +e
  output="$("$@" 2>&1)"
  status=$?
  set -e
  if [[ "$status" -ne 0 ]]; then
    printf 'classification=environment_blocked provider=utm command=%q exit=%s\n' "$description" "$status" >&2
    printf '%s\n' "$output" >&2
    exit "$status"
  fi
  printf '%s\n' "$output"
}

if [[ "$mode" == "dry-run" ]]; then
  echo "classification=dry_run provider=utm mutation=true"
  echo "command=$bin doctor --provider utm --json"
  echo "command=$bin warmup --provider utm --slug <generated> --keep"
  echo "command=$bin run --provider utm --id <generated> --keep -- cmd.exe ..."
  echo "command=$bin stop --provider utm --id <generated>"
  echo "command=$bin doctor --provider utm --json"
  exit 0
fi

if [[ "${CRABBOX_LIVE:-}" != "1" ]]; then
  echo "classification=disabled provider=utm mutation=false reason=CRABBOX_LIVE_not_1"
  exit 0
fi

if [[ ! -x "$bin" ]]; then
  echo "missing crabbox binary: $bin" >&2
  echo "build first: go build -trimpath -o bin/crabbox ./cmd/crabbox" >&2
  exit 2
fi
if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "classification=environment_blocked provider=utm reason=requires_apple_silicon_macos" >&2
  exit 1
fi
if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "classification=validation_failed provider=utm reason=repository_required" >&2
  exit 1
fi

doctor_output="$(run_capture "$bin doctor --provider utm --json" "$bin" doctor --provider utm --json)"
printf '%s\n' "$doctor_output"
if [[ "$doctor_output" != *'"provider":"utm"'* || "$doctor_output" != *'"ok":true'* ]]; then
  echo "classification=validation_failed provider=utm reason=doctor_contract" >&2
  exit 1
fi

cleanup_armed=1
run_capture "$bin warmup --provider utm --slug $slug --keep" \
  "$bin" warmup --provider utm --slug "$slug" --keep >/dev/null

run_output="$(run_capture "$bin run --provider utm --id $slug --keep" \
  "$bin" run --provider utm --id "$slug" --keep -- \
  cmd.exe /d /s /c 'if exist go.mod (echo CRABBOX_UTM_LIVE_SMOKE_OK) else (exit /b 9)')"
printf '%s\n' "$run_output"
if [[ "$run_output" != *CRABBOX_UTM_LIVE_SMOKE_OK* ]]; then
  echo "classification=validation_failed provider=utm reason=missing_run_marker" >&2
  exit 1
fi

status_output="$(run_capture "$bin status --provider utm --id $slug" \
  "$bin" status --provider utm --id "$slug")"
printf '%s\n' "$status_output"
if [[ "$status_output" != *"slug=$slug"* || "$status_output" != *"state=ready"* ]]; then
  echo "classification=validation_failed provider=utm reason=unexpected_lease_status" >&2
  exit 1
fi

run_capture "$bin stop --provider utm --id $slug" \
  "$bin" stop --provider utm --id "$slug" >/dev/null
cleanup_armed=0

post_doctor="$(run_capture "$bin doctor --provider utm --json" "$bin" doctor --provider utm --json)"
if [[ "$post_doctor" != *'"provider":"utm"'* || "$post_doctor" != *'"ok":true'* ]]; then
  echo "classification=validation_failed provider=utm reason=source_template_not_ready_after_release" >&2
  exit 1
fi

printf 'classification=live_utm_smoke_passed slug=%s target=windows sync=complete cleanup=exact source_template=stopped\n' "$slug"
