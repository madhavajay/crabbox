//go:build darwin

package lume

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseForeignLsofUse(t *testing.T) {
	for _, test := range []struct {
		name    string
		output  string
		want    string
		wantErr bool
	}{
		{name: "empty"},
		{name: "self", output: "p123\nfcwd\nf4\n"},
		{name: "foreign", output: "p123\nf4\np456\nf7\n", want: "process 456"},
		{name: "foreign first", output: "p456\nf7\np123\nf4\n", want: "process 456"},
		{name: "invalid process", output: "pnot-a-pid\nf4\n", wantErr: true},
		{name: "file before process", output: "f4\n", wantErr: true},
		{name: "diagnostic", output: "lsof: warning\n", wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseForeignLsofUse([]byte(test.output), 123)
			if (err != nil) != test.wantErr {
				t.Fatalf("error=%v wantErr=%v", err, test.wantErr)
			}
			if got != test.want {
				t.Fatalf("use=%q want %q", got, test.want)
			}
		})
	}
}

func TestSystemForeignVMUseIgnoresItsCaller(t *testing.T) {
	dir := t.TempDir()
	file, err := os.OpenFile(filepath.Join(dir, "open"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()

	use, err := systemForeignVMUse(dir)
	if err != nil {
		t.Fatal(err)
	}
	if use != "" {
		t.Fatalf("use=%q", use)
	}
}
