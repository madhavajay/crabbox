//go:build darwin

package lume

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func systemForeignVMUse(path string) (string, error) {
	output, err := exec.Command("/usr/sbin/lsof", "-F", "p", "+D", path).Output()
	var exitErr *exec.ExitError
	if err != nil {
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 || len(strings.TrimSpace(string(exitErr.Stderr))) != 0 {
			return "", err
		}
	}
	return parseForeignLsofUse(output, os.Getpid())
}

// macOS lsof can exit 1 even when its machine-readable stdout contains
// matching records. Treat only valid p/f records as usable output and keep
// malformed or diagnostic output fail-closed.
func parseForeignLsofUse(output []byte, selfPID int) (string, error) {
	self := strconv.Itoa(selfPID)
	sawProcess := false
	foreign := ""
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			pid := line[1:]
			parsed, err := strconv.Atoi(pid)
			if err != nil || parsed <= 0 || strconv.Itoa(parsed) != pid {
				return "", fmt.Errorf("invalid lsof process record")
			}
			sawProcess = true
			if pid != self && foreign == "" {
				foreign = fmt.Sprintf("process %s", pid)
			}
		case 'f':
			if !sawProcess || len(line) == 1 {
				return "", fmt.Errorf("invalid lsof file record")
			}
		default:
			return "", fmt.Errorf("invalid lsof output")
		}
	}
	return foreign, nil
}
