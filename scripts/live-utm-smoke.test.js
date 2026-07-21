import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";

const repoRoot = path.resolve(import.meta.dirname, "..");

function writeExecutable(file, body) {
	fs.writeFileSync(file, body, "utf8");
	fs.chmodSync(file, 0o755);
}

function setupFixture() {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "crabbox-live-utm-smoke-"));
	const calls = path.join(dir, "calls.log");
	const slugFile = path.join(dir, "slug");
	const fakeCrabbox = path.join(dir, "crabbox");
	writeExecutable(
		fakeCrabbox,
		`#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>${JSON.stringify(calls)}
case " $* " in
  " doctor --provider utm --json ")
    printf '{"ok":true,"provider":"utm","checks":[]}\n'
    ;;
  *" warmup --provider utm --slug "*" --keep ")
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == "--slug" ]]; then printf '%s' "$2" >${JSON.stringify(slugFile)}; break; fi
      shift
    done
    ;;
  *" run --provider utm --id "*)
    printf 'CRABBOX_UTM_LIVE_SMOKE_OK\n'
    ;;
  *" status --provider utm --id "*)
    slug="$(cat ${JSON.stringify(slugFile)})"
    printf 'cbx_test slug=%s provider=utm state=ready\n' "$slug"
    ;;
  *" stop --provider utm --id "*)
    ;;
  *)
    printf 'unexpected crabbox args: %s\n' "$*" >&2
    exit 64
    ;;
esac
`,
	);
	writeExecutable(
		path.join(dir, "uname"),
		`#!/usr/bin/env bash
case "\${1:-}" in
  -s) echo Darwin ;;
  -m) echo arm64 ;;
  *) echo Darwin ;;
esac
`,
	);
	writeExecutable(
		path.join(dir, "git"),
		`#!/usr/bin/env bash
[[ "$*" == "rev-parse --is-inside-work-tree" ]] && { echo true; exit 0; }
exit 64
`,
	);
	return { calls, dir, fakeCrabbox };
}

test("help documents the destructive UTM prerequisites", () => {
	const result = spawnSync("bash", ["scripts/live-utm-smoke.sh", "--help"], {
		cwd: repoRoot,
		encoding: "utf8",
	});
	assert.equal(result.status, 0, result.stderr || result.stdout);
	assert.match(result.stdout, /destructive opt-in UTM Windows 11 ARM64 lifecycle smoke/);
	assert.match(result.stdout, /CRABBOX_UTM_TEMPLATE_MANIFEST/);
});

test("dry-run requires no binary and reports every lifecycle phase", () => {
	const result = spawnSync("bash", ["scripts/live-utm-smoke.sh", "--dry-run"], {
		cwd: repoRoot,
		env: { ...process.env, CRABBOX_BIN: path.join(os.tmpdir(), "missing-crabbox") },
		encoding: "utf8",
	});
	assert.equal(result.status, 0, result.stderr || result.stdout);
	assert.match(result.stdout, /classification=dry_run provider=utm mutation=true/);
	for (const phase of ["doctor", "warmup", "run", "stop"]) {
		assert.match(result.stdout, new RegExp(`command=.* ${phase} `));
	}
});

test("live mode is non-mutating without the explicit gate", () => {
	const result = spawnSync("bash", ["scripts/live-utm-smoke.sh"], {
		cwd: repoRoot,
		env: { ...process.env, CRABBOX_LIVE: "", CRABBOX_BIN: path.join(os.tmpdir(), "missing-crabbox") },
		encoding: "utf8",
	});
	assert.equal(result.status, 0, result.stderr || result.stdout);
	assert.match(result.stdout, /classification=disabled provider=utm mutation=false reason=CRABBOX_LIVE_not_1/);
});

test("live mode exercises provision, Windows run, exact cleanup, and source recheck", () => {
	const fixture = setupFixture();
	const result = spawnSync("bash", ["scripts/live-utm-smoke.sh"], {
		cwd: repoRoot,
		env: {
			...process.env,
			PATH: `${fixture.dir}:${process.env.PATH}`,
			CRABBOX_LIVE: "1",
			CRABBOX_BIN: fixture.fakeCrabbox,
		},
		encoding: "utf8",
	});
	assert.equal(result.status, 0, result.stderr || result.stdout);
	assert.match(result.stdout, /CRABBOX_UTM_LIVE_SMOKE_OK/);
	assert.match(result.stdout, /classification=live_utm_smoke_passed/);
	assert.match(result.stdout, /cleanup=exact source_template=stopped/);
	const calls = fs.readFileSync(fixture.calls, "utf8");
	assert.equal((calls.match(/^doctor --provider utm --json$/gm) || []).length, 2);
	assert.match(calls, /^warmup --provider utm --slug utm-live-smoke-.* --keep$/m);
	assert.match(calls, /^run --provider utm --id utm-live-smoke-.* --keep -- cmd\.exe /m);
	assert.match(calls, /^stop --provider utm --id utm-live-smoke-/m);
});
