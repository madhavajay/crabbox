package utm

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gofrs/flock"
	core "github.com/openclaw/crabbox/internal/cli"
)

var utmOperationMutex sync.Mutex

func lockUTMOperations(ctx context.Context) (func(), error) {
	utmOperationMutex.Lock()
	stateDir, err := core.CrabboxStateDir()
	if err != nil {
		utmOperationMutex.Unlock()
		return nil, err
	}
	lockDir := filepath.Join(stateDir, "claim-locks")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		utmOperationMutex.Unlock()
		return nil, exit(2, "create UTM operation lock directory: %v", err)
	}
	fileLock := flock.New(filepath.Join(lockDir, "utm-windows.lock"), flock.SetPermissions(0o600))
	locked, err := fileLock.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil || !locked {
		utmOperationMutex.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, exit(2, "UTM operation lock was not acquired")
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = fileLock.Unlock()
			utmOperationMutex.Unlock()
		})
	}, nil
}
