package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	reviewedWisodownVersion = "0.1.2"
	reviewedWisodownCommit  = "b4a7b5fbf1ff435b4fe098e976fa828de2883423"
	maxWindowsISOBytes      = int64(16 << 30)
	maxWisodownOutputBytes  = 64 << 10
)

type windowsISODownloadOptions struct {
	CLIPath        string
	Language       string
	OutputDir      string
	ExpectedSHA256 string
	Threads        int
}

type windowsISODownloadResult struct {
	Provider      string `json:"provider"`
	Architecture  string `json:"architecture"`
	Source        string `json:"source"`
	SourceVersion string `json:"sourceVersion"`
	Path          string `json:"path"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
}

func (a App) imageDownload(ctx context.Context, args []string) error {
	return a.imageDownloadWithRunner(ctx, args, execCommandRunner{})
}

func (a App) imageDownloadWithRunner(ctx context.Context, args []string, runner CommandRunner) error {
	defaultCLI := strings.TrimSpace(os.Getenv("CRABBOX_WISODOWN_CLI"))
	if defaultCLI == "" {
		defaultCLI = "wisodown"
	}
	fs := newFlagSet("image download", a.Stderr)
	provider := fs.String("provider", "utm", "local image consumer: utm")
	language := fs.String("language", "English", "Windows language exactly as Microsoft lists it")
	output := fs.String("output", ".", "directory that receives the downloaded ISO")
	cliPath := fs.String("wisodown-cli", defaultCLI, "path to the reviewed wisodown CLI")
	expectedSHA256 := fs.String("sha256", "", "optional expected ISO SHA-256 (64 hexadecimal characters)")
	threads := fs.Int("threads", 8, "parallel wisodown HTTP range requests")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return exit(2, "usage: crabbox image download [--provider utm] [--language English] [--output <directory>] [--wisodown-cli <path>] [--sha256 <digest>] [--threads <n>] [--json]")
	}
	switch normalizeProviderName(*provider) {
	case "utm", "utm-windows", "utm-win11":
	default:
		return exit(2, "image download currently supports provider=utm only")
	}
	if strings.TrimSpace(*cliPath) == "" {
		return exit(2, "--wisodown-cli must not be empty")
	}
	if strings.TrimSpace(*language) == "" || len(*language) > 100 {
		return exit(2, "--language must be between 1 and 100 characters")
	}
	if *threads < 1 || *threads > 32 {
		return exit(2, "--threads must be between 1 and 32")
	}
	digest, err := normalizeWindowsISOSHA256(*expectedSHA256)
	if err != nil {
		return err
	}
	result, err := downloadUTMWindowsISO(ctx, windowsISODownloadOptions{
		CLIPath:        expandUserPath(strings.TrimSpace(*cliPath)),
		Language:       strings.TrimSpace(*language),
		OutputDir:      expandUserPath(strings.TrimSpace(*output)),
		ExpectedSHA256: digest,
		Threads:        *threads,
	}, runner, a.Stderr)
	if err != nil {
		return err
	}
	if *jsonOut {
		return json.NewEncoder(a.Stdout).Encode(result)
	}
	fmt.Fprintf(a.Stdout, "downloaded provider=%s architecture=%s source=%s@%s path=%q bytes=%d sha256=%s\n",
		result.Provider, result.Architecture, result.Source, result.SourceVersion, result.Path, result.Size, result.SHA256)
	return nil
}

func downloadUTMWindowsISO(ctx context.Context, opts windowsISODownloadOptions, runner CommandRunner, progress io.Writer) (windowsISODownloadResult, error) {
	if runner == nil {
		return windowsISODownloadResult{}, exit(2, "wisodown command runner is unavailable")
	}
	if progress == nil {
		progress = io.Discard
	}
	versionResult, err := runner.Run(ctx, LocalCommandRequest{
		Name:                   opts.CLIPath,
		Args:                   []string{"--version"},
		Env:                    safeWisodownEnvironment(os.Environ()),
		MaxCapturedOutputBytes: maxWisodownOutputBytes,
		CancelGracePeriod:      2 * time.Second,
	})
	if err != nil {
		return windowsISODownloadResult{}, exit(2, "run %s --version: %v. Install the reviewed CLI with `cargo install --git https://github.com/ntkrnl64/wisodown --rev %s --locked --bin wisodown`, or set --wisodown-cli", opts.CLIPath, err, reviewedWisodownCommit)
	}
	version, err := requireReviewedWisodownVersion(versionResult.Stdout)
	if err != nil {
		return windowsISODownloadResult{}, err
	}

	outputDir := opts.OutputDir
	if outputDir == "" {
		outputDir = "."
	}
	outputDir, err = filepath.Abs(outputDir)
	if err != nil {
		return windowsISODownloadResult{}, exit(2, "resolve image output directory: %v", err)
	}
	if err := os.MkdirAll(outputDir, 0o700); err != nil {
		return windowsISODownloadResult{}, exit(2, "create image output directory: %v", err)
	}
	outputInfo, err := os.Stat(outputDir)
	if err != nil || !outputInfo.IsDir() {
		return windowsISODownloadResult{}, exit(2, "image output is not a directory: %s", outputDir)
	}
	stageDir, err := os.MkdirTemp(outputDir, ".crabbox-wisodown-")
	if err != nil {
		return windowsISODownloadResult{}, exit(2, "create private image staging directory: %v", err)
	}
	defer os.RemoveAll(stageDir)
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return windowsISODownloadResult{}, exit(2, "secure image staging directory: %v", err)
	}

	toolArgs := []string{
		"--edition", "arm64",
		"--language", opts.Language,
		"--output", stageDir,
		"--threads", strconv.Itoa(opts.Threads),
	}
	if opts.ExpectedSHA256 != "" {
		toolArgs = append(toolArgs, "--verify", opts.ExpectedSHA256)
	}
	_, err = runner.Run(ctx, LocalCommandRequest{
		Name:                 opts.CLIPath,
		Args:                 toolArgs,
		Env:                  safeWisodownEnvironment(os.Environ()),
		Stdout:               progress,
		Stderr:               progress,
		DisableOutputCapture: true,
		CancelGracePeriod:    2 * time.Second,
	})
	if err != nil {
		return windowsISODownloadResult{}, exit(5, "wisodown Windows 11 ARM64 download failed: %v", err)
	}

	stagedPath, info, err := soleStagedWindowsISO(stageDir)
	if err != nil {
		return windowsISODownloadResult{}, err
	}
	if info.Size() <= 0 || info.Size() > maxWindowsISOBytes {
		return windowsISODownloadResult{}, exit(5, "downloaded Windows ISO has invalid size %d bytes", info.Size())
	}
	if err := os.Chmod(stagedPath, 0o600); err != nil {
		return windowsISODownloadResult{}, exit(5, "secure downloaded Windows ISO: %v", err)
	}
	actualSHA256, err := windowsISOFileSHA256(stagedPath)
	if err != nil {
		return windowsISODownloadResult{}, exit(5, "hash downloaded Windows ISO: %v", err)
	}
	if opts.ExpectedSHA256 != "" && actualSHA256 != opts.ExpectedSHA256 {
		return windowsISODownloadResult{}, exit(5, "downloaded Windows ISO SHA-256 mismatch: expected %s got %s", opts.ExpectedSHA256, actualSHA256)
	}

	destination := filepath.Join(outputDir, filepath.Base(stagedPath))
	if _, err := os.Lstat(destination); err == nil {
		return windowsISODownloadResult{}, exit(2, "refusing to overwrite existing image: %s", destination)
	} else if !errors.Is(err, os.ErrNotExist) {
		return windowsISODownloadResult{}, exit(2, "inspect image destination: %v", err)
	}
	if err := os.Rename(stagedPath, destination); err != nil {
		return windowsISODownloadResult{}, exit(5, "publish downloaded Windows ISO: %v", err)
	}
	return windowsISODownloadResult{
		Provider:      "utm",
		Architecture:  ArchitectureARM64,
		Source:        "wisodown",
		SourceVersion: version,
		Path:          destination,
		Size:          info.Size(),
		SHA256:        actualSHA256,
	}, nil
}

func requireReviewedWisodownVersion(output string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(output))
	if len(fields) != 2 || fields[0] != "wisodown" {
		return "", exit(2, "wisodown --version returned unsupported output; expected `wisodown %s`", reviewedWisodownVersion)
	}
	if fields[1] != reviewedWisodownVersion {
		return "", exit(2, "unsupported wisodown version %q; this Crabbox release reviewed version %s at commit %s", fields[1], reviewedWisodownVersion, reviewedWisodownCommit)
	}
	return fields[1], nil
}

func normalizeWindowsISOSHA256(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "sha256:")
	if value == "" {
		return "", nil
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return "", exit(2, "--sha256 must be 64 hexadecimal characters")
	}
	return value, nil
}

func soleStagedWindowsISO(stageDir string) (string, os.FileInfo, error) {
	entries, err := os.ReadDir(stageDir)
	if err != nil {
		return "", nil, exit(5, "inspect wisodown staging directory: %v", err)
	}
	if len(entries) != 1 {
		return "", nil, exit(5, "wisodown produced %d staging entries; expected exactly one ISO", len(entries))
	}
	entry := entries[0]
	if entry.Type()&os.ModeSymlink != 0 || !strings.EqualFold(filepath.Ext(entry.Name()), ".iso") {
		return "", nil, exit(5, "wisodown produced an unexpected staging entry: %s", entry.Name())
	}
	info, err := entry.Info()
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, exit(5, "wisodown output is not a regular ISO file: %s", entry.Name())
	}
	return filepath.Join(stageDir, entry.Name()), info, nil
}

func windowsISOFileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func safeWisodownEnvironment(environment []string) []string {
	allowed := map[string]bool{
		"ALL_PROXY": true, "HOME": true, "HTTPS_PROXY": true, "HTTP_PROXY": true,
		"LANG": true, "LC_ALL": true, "LC_CTYPE": true, "NO_COLOR": true,
		"NO_PROXY": true, "PATH": true, "SSL_CERT_DIR": true, "SSL_CERT_FILE": true,
		"TEMP": true, "TERM": true, "TMP": true, "TMPDIR": true, "USER": true,
	}
	result := make([]string, 0, len(environment))
	for _, entry := range environment {
		name, _, ok := strings.Cut(entry, "=")
		if ok && allowed[strings.ToUpper(strings.TrimSpace(name))] {
			result = append(result, entry)
		}
	}
	return result
}
