package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type wisodownTestRunner struct {
	version     string
	downloadErr error
	extraOutput bool
	calls       []LocalCommandRequest
	payload     []byte
}

func (r *wisodownTestRunner) Run(_ context.Context, req LocalCommandRequest) (LocalCommandResult, error) {
	r.calls = append(r.calls, req)
	if slices.Equal(req.Args, []string{"--version"}) {
		if r.version == "" {
			r.version = "wisodown " + reviewedWisodownVersion
		}
		return LocalCommandResult{Stdout: r.version + "\n"}, nil
	}
	if r.downloadErr != nil {
		return LocalCommandResult{}, r.downloadErr
	}
	output := flagArgument(req.Args, "--output")
	if output == "" {
		return LocalCommandResult{}, errors.New("missing --output")
	}
	payload := r.payload
	if payload == nil {
		payload = []byte("test Windows ARM64 ISO")
	}
	if err := os.WriteFile(filepath.Join(output, "Win11_Test_English_Arm64.iso"), payload, 0o644); err != nil {
		return LocalCommandResult{}, err
	}
	if r.extraOutput {
		if err := os.WriteFile(filepath.Join(output, "unexpected.txt"), []byte("unexpected"), 0o600); err != nil {
			return LocalCommandResult{}, err
		}
	}
	return LocalCommandResult{}, nil
}

func flagArgument(args []string, name string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == name {
			return args[index+1]
		}
	}
	return ""
}

func TestImageDownloadUsesReviewedWisodownContract(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "must-not-reach-downloader")
	output := t.TempDir()
	payload := []byte("test Windows ARM64 ISO")
	sum := sha256.Sum256(payload)
	expected := hex.EncodeToString(sum[:])
	runner := &wisodownTestRunner{payload: payload}

	result, err := downloadUTMWindowsISO(context.Background(), windowsISODownloadOptions{
		CLIPath:        "/opt/wisodown",
		Language:       "English",
		OutputDir:      output,
		ExpectedSHA256: expected,
		Threads:        4,
	}, runner, bytes.NewBuffer(nil))
	if err != nil {
		t.Fatal(err)
	}
	if result.Provider != "utm" || result.Architecture != ArchitectureARM64 || result.Source != "wisodown" || result.SourceVersion != reviewedWisodownVersion || result.SHA256 != expected || result.Size != int64(len(payload)) {
		t.Fatalf("result=%#v", result)
	}
	if len(runner.calls) != 2 {
		t.Fatalf("calls=%d", len(runner.calls))
	}
	download := runner.calls[1]
	for _, pair := range [][2]string{{"--edition", "arm64"}, {"--language", "English"}, {"--threads", "4"}, {"--verify", expected}} {
		if got := flagArgument(download.Args, pair[0]); got != pair[1] {
			t.Fatalf("%s=%q want %q in %v", pair[0], got, pair[1], download.Args)
		}
	}
	if slices.Contains(download.Args, "--no-verify") {
		t.Fatalf("download disabled verification: %v", download.Args)
	}
	if strings.Contains(strings.Join(download.Env, "\n"), "AWS_SECRET_ACCESS_KEY") {
		t.Fatalf("ambient provider credential reached downloader: %v", download.Env)
	}
	info, err := os.Stat(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ISO mode=%o want 600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(output)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(result.Path) {
		t.Fatalf("output entries=%v", entries)
	}
}

func TestImageDownloadRejectsUnreviewedWisodownVersion(t *testing.T) {
	runner := &wisodownTestRunner{version: "wisodown 0.2.0"}
	_, err := downloadUTMWindowsISO(context.Background(), windowsISODownloadOptions{
		CLIPath: "wisodown", Language: "English", OutputDir: t.TempDir(), Threads: 8,
	}, runner, bytes.NewBuffer(nil))
	if err == nil || !strings.Contains(err.Error(), "unsupported wisodown version") {
		t.Fatalf("err=%v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("unreviewed CLI reached download: calls=%d", len(runner.calls))
	}
}

func TestImageDownloadRejectsAmbiguousToolOutput(t *testing.T) {
	runner := &wisodownTestRunner{extraOutput: true}
	_, err := downloadUTMWindowsISO(context.Background(), windowsISODownloadOptions{
		CLIPath: "wisodown", Language: "English", OutputDir: t.TempDir(), Threads: 8,
	}, runner, bytes.NewBuffer(nil))
	if err == nil || !strings.Contains(err.Error(), "expected exactly one ISO") {
		t.Fatalf("err=%v", err)
	}
}

func TestImageDownloadCommandPrintsMachineReadableResult(t *testing.T) {
	output := t.TempDir()
	runner := &wisodownTestRunner{}
	var stdout bytes.Buffer
	app := App{Stdout: &stdout, Stderr: bytes.NewBuffer(nil)}
	if err := app.imageDownloadWithRunner(context.Background(), []string{
		"--provider", "utm-win11",
		"--wisodown-cli", "/opt/wisodown",
		"--language", "Japanese",
		"--output", output,
		"--threads", "2",
		"--json",
	}, runner); err != nil {
		t.Fatal(err)
	}
	var result windowsISODownloadResult
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatalf("decode %q: %v", stdout.String(), err)
	}
	if result.Provider != "utm" || result.Architecture != "arm64" || !strings.HasSuffix(result.Path, ".iso") {
		t.Fatalf("result=%#v", result)
	}
	if got := flagArgument(runner.calls[1].Args, "--language"); got != "Japanese" {
		t.Fatalf("language=%q", got)
	}
}

func TestImageDownloadCommandValidatesInputsWithoutRunningTool(t *testing.T) {
	for _, args := range [][]string{
		{"--provider", "aws"},
		{"--threads", "0"},
		{"--sha256", "bad"},
		{"unexpected"},
	} {
		runner := &wisodownTestRunner{}
		app := App{Stdout: bytes.NewBuffer(nil), Stderr: bytes.NewBuffer(nil)}
		if err := app.imageDownloadWithRunner(context.Background(), args, runner); err == nil {
			t.Fatalf("args=%v succeeded", args)
		}
		if len(runner.calls) != 0 {
			t.Fatalf("args=%v invoked downloader", args)
		}
	}
}

func TestNormalizeWindowsISOSHA256(t *testing.T) {
	value := strings.Repeat("A", 64)
	got, err := normalizeWindowsISOSHA256("sha256:" + value)
	if err != nil || got != strings.ToLower(value) {
		t.Fatalf("digest=%q err=%v", got, err)
	}
	if _, err := normalizeWindowsISOSHA256("abc"); err == nil {
		t.Fatal("short digest accepted")
	}
}
