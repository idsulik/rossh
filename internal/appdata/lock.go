package appdata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Default bounded waits for Locks.
const (
	// DefaultJobLockWait is how long Locks.Job waits for another rossh
	// process to release a job before giving up. Jobs are held for a whole
	// run, so a short wait is enough to tell a quick save from a busy job.
	DefaultJobLockWait = 3 * time.Second
	// DefaultEndpointLockWait is how long Locks.Endpoint waits for another
	// rossh process to finish editing a server. One edit step takes a few
	// round trips, each bounded by the engine's host timeout.
	DefaultEndpointLockWait = 2 * time.Minute
	// lockPollInterval is how often a busy lock is tried again.
	lockPollInterval = 50 * time.Millisecond
)

// ErrLockBusy is wrapped by the errors Locks returns when another rossh
// process holds a lock for longer than the bounded wait.
var ErrLockBusy = errors.New("busy in another rossh process")

// errWouldBlock is returned by tryLockFile when another open file holds the
// lock.
var errWouldBlock = errors.New("lock held elsewhere")

// Locks hands out advisory file locks in Dir that every rossh process on the
// machine (the app and the CLI) honours: one per job, held while a job is
// loaded, changed and saved, and one per login endpoint, held while a
// server's authorized_keys is edited. They complement the in-process locks,
// which still serialise work inside one process.
//
// The locks are flock(2) locks on Unix and LockFileEx locks on Windows, so
// the operating system releases them when a process exits or crashes. A lock
// is re-entrant within one Locks value: nested holders share the file lock,
// which is released when the last of them unlocks. Use one Locks value per
// process; two values in one process exclude each other like two processes.
//
// Lock files are small and never deleted (deleting a lock file that another
// process is about to lock would let both proceed).
type Locks struct {
	// Dir holds the lock files; it is created with mode 0700 if needed.
	Dir string
	// JobWait and EndpointWait bound the wait for a lock held by another
	// process (DefaultJobLockWait and DefaultEndpointLockWait if zero).
	JobWait      time.Duration
	EndpointWait time.Duration

	mu   sync.Mutex
	held map[string]*heldLock
}

type heldLock struct {
	f *os.File
	n int
}

// NewLocks returns the locks of the rossh data directory dataDir, in
// <dataDir>/locks.
func NewLocks(dataDir string) *Locks {
	return &Locks{Dir: filepath.Join(dataDir, "locks")}
}

// Job takes the lock of job id, waiting at most JobWait for another rossh
// process to release it. The returned unlock may be called more than once.
func (l *Locks) Job(ctx context.Context, id string) (unlock func(), err error) {
	wait := l.JobWait
	if wait <= 0 {
		wait = DefaultJobLockWait
	}
	return l.acquire(ctx, "job-"+id, wait, func() error {
		return fmt.Errorf("job %s is %w; try again when it finishes", id, ErrLockBusy)
	})
}

// Endpoint takes the lock of a login endpoint (an inventory endpoint,
// lower(hostname):port:user), waiting at most EndpointWait for another
// rossh process to release it. The returned unlock may be called more than
// once.
func (l *Locks) Endpoint(ctx context.Context, endpoint string) (unlock func(), err error) {
	wait := l.EndpointWait
	if wait <= 0 {
		wait = DefaultEndpointLockWait
	}
	return l.acquire(ctx, "endpoint-"+endpoint, wait, func() error {
		return fmt.Errorf("host %s is %w; try again when it finishes", endpoint, ErrLockBusy)
	})
}

// Named takes the lock of a named resource that is neither a job nor an
// endpoint, such as a small shared record file or an account, waiting at
// most JobWait for another rossh process to release it. The returned
// unlock may be called more than once.
func (l *Locks) Named(ctx context.Context, name string) (unlock func(), err error) {
	wait := l.JobWait
	if wait <= 0 {
		wait = DefaultJobLockWait
	}
	return l.acquire(ctx, "named-"+name, wait, func() error {
		return fmt.Errorf("%s is %w; try again in a moment", name, ErrLockBusy)
	})
}

// JobBusy reports whether another rossh process holds the lock of job id
// right now. It never waits. A job this Locks value holds is not busy.
func (l *Locks) JobBusy(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	name := "job-" + id
	if l.held[name] != nil {
		return false
	}
	f, err := l.tryLocked(name)
	if err != nil {
		return errors.Is(err, errWouldBlock)
	}
	unlockFile(f)
	f.Close()
	return false
}

// acquire takes the named lock, trying again every lockPollInterval until
// wait has passed or ctx ends.
func (l *Locks) acquire(ctx context.Context, name string, wait time.Duration, busy func() error) (func(), error) {
	deadline := time.Now().Add(wait)
	for {
		l.mu.Lock()
		if h := l.held[name]; h != nil {
			h.n++
			l.mu.Unlock()
			return l.unlocker(name), nil
		}
		f, err := l.tryLocked(name)
		if err == nil {
			if l.held == nil {
				l.held = map[string]*heldLock{}
			}
			l.held[name] = &heldLock{f: f, n: 1}
			l.mu.Unlock()
			return l.unlocker(name), nil
		}
		l.mu.Unlock()
		if !errors.Is(err, errWouldBlock) {
			return nil, err
		}
		if !time.Now().Before(deadline) {
			return nil, busy()
		}
		t := time.NewTimer(min(lockPollInterval, time.Until(deadline)))
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		}
	}
}

// tryLocked opens the lock file of name and locks it without waiting. l.mu
// must be held.
func (l *Locks) tryLocked(name string) (*os.File, error) {
	if err := os.MkdirAll(l.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create lock directory: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(l.Dir, lockFileName(name)), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := tryLockFile(f); err != nil {
		f.Close()
		if errors.Is(err, errWouldBlock) {
			return nil, err
		}
		return nil, fmt.Errorf("lock %s: %w", f.Name(), err)
	}
	return f, nil
}

// unlocker returns a function that drops one hold on name, at most once.
func (l *Locks) unlocker(name string) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			h := l.held[name]
			if h == nil {
				return
			}
			h.n--
			if h.n > 0 {
				return
			}
			delete(l.held, name)
			unlockFile(h.f)
			h.f.Close()
		})
	}
}

// lockFileName maps a lock name, which may hold characters that are not
// valid in file names (such as ':' on Windows), to a file name.
func lockFileName(name string) string {
	sum := sha256.Sum256([]byte(name))
	prefix, _, _ := strings.Cut(name, "-")
	return prefix + "-" + hex.EncodeToString(sum[:12]) + ".lock"
}
