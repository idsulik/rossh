package appdata

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Two Locks values stand for two rossh processes: each opens its own lock
// files, and the OS lock belongs to the open file, so they exclude each
// other even within this test process.

func TestJobLockBusyInOtherHolder(t *testing.T) {
	dir := t.TempDir()
	gui := &Locks{Dir: dir}
	cli := &Locks{Dir: dir, JobWait: 200 * time.Millisecond}

	unlock, err := gui.Job(context.Background(), "20261209T101010Z-0a1b2c3d")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = cli.Job(context.Background(), "20261209T101010Z-0a1b2c3d")
	waited := time.Since(start)
	if !errors.Is(err, ErrLockBusy) {
		t.Fatalf("second holder: got %v, want ErrLockBusy", err)
	}
	if !strings.Contains(err.Error(), "job 20261209T101010Z-0a1b2c3d is busy in another rossh process") {
		t.Fatalf("unclear error: %q", err)
	}
	if waited < 150*time.Millisecond || waited > 3*time.Second {
		t.Fatalf("waited %v, want about the bounded 200ms", waited)
	}

	unlock()
	unlock() // harmless
	again, err := cli.Job(context.Background(), "20261209T101010Z-0a1b2c3d")
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again()
}

func TestEndpointLockBusyInOtherHolder(t *testing.T) {
	dir := t.TempDir()
	a := &Locks{Dir: dir}
	b := &Locks{Dir: dir, EndpointWait: 100 * time.Millisecond}

	unlock, err := a.Endpoint(context.Background(), "web1.example.com:22:deploy")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	_, err = b.Endpoint(context.Background(), "web1.example.com:22:deploy")
	if !errors.Is(err, ErrLockBusy) || !strings.Contains(err.Error(), "host web1.example.com:22:deploy is busy in another rossh process") {
		t.Fatalf("got %v", err)
	}
	// Other endpoints and the same name as a job are separate locks.
	other, err := b.Endpoint(context.Background(), "web2.example.com:22:deploy")
	if err != nil {
		t.Fatalf("other endpoint: %v", err)
	}
	other()
	job, err := b.Job(context.Background(), "web1.example.com:22:deploy")
	if err != nil {
		t.Fatalf("job with the same name: %v", err)
	}
	job()
}

func TestLockWaitsForRelease(t *testing.T) {
	dir := t.TempDir()
	a := &Locks{Dir: dir}
	b := &Locks{Dir: dir, EndpointWait: 10 * time.Second}

	unlock, err := a.Endpoint(context.Background(), "db:22:root")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		unlock()
	}()
	start := time.Now()
	got, err := b.Endpoint(context.Background(), "db:22:root")
	if err != nil {
		t.Fatalf("waiting holder: %v", err)
	}
	defer got()
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("acquired after %v, before the first holder released", d)
	}
}

func TestLockWaitStopsWithContext(t *testing.T) {
	dir := t.TempDir()
	a := &Locks{Dir: dir}
	b := &Locks{Dir: dir, EndpointWait: time.Minute}
	unlock, err := a.Endpoint(context.Background(), "db:22:root")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := b.Endpoint(ctx, "db:22:root"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want the context's error", err)
	}
}

func TestLockReentrantWithinHolder(t *testing.T) {
	dir := t.TempDir()
	a := &Locks{Dir: dir}
	b := &Locks{Dir: dir, JobWait: 50 * time.Millisecond}

	outer, err := a.Job(context.Background(), "j1")
	if err != nil {
		t.Fatal(err)
	}
	inner, err := a.Job(context.Background(), "j1")
	if err != nil {
		t.Fatalf("nested hold in the same holder: %v", err)
	}
	if a.JobBusy("j1") {
		t.Fatal("a job held by this holder reported busy")
	}
	if !b.JobBusy("j1") {
		t.Fatal("JobBusy: want true while another holder has the job")
	}
	inner()
	inner() // a second call must not drop the outer hold
	if _, err := b.Job(context.Background(), "j1"); !errors.Is(err, ErrLockBusy) {
		t.Fatalf("after the inner unlock: got %v, want still busy", err)
	}
	outer()
	if b.JobBusy("j1") {
		t.Fatal("JobBusy after release")
	}
	got, err := b.Job(context.Background(), "j1")
	if err != nil {
		t.Fatalf("after the outer unlock: %v", err)
	}
	got()
}

// helperEnv makes the test binary act as another rossh process that holds a
// lock (see TestLockHelperProcess).
const helperEnv = "ROSSH_LOCK_HELPER_DIR"

func TestLockHelperProcess(t *testing.T) {
	dir := os.Getenv(helperEnv)
	if dir == "" {
		t.Skip("helper process only")
	}
	l := &Locks{Dir: dir}
	unlock, err := l.Endpoint(context.Background(), "shared:22:me")
	if err != nil {
		os.Stdout.WriteString("error " + err.Error() + "\n")
		os.Exit(1)
	}
	os.Stdout.WriteString("locked\n")
	// Hold the lock until the parent closes stdin, then exit without
	// unlocking: the OS must release it.
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	_ = unlock
	os.Exit(0)
}

func TestEndpointLockAcrossProcesses(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), helperEnv+"="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "locked" {
		t.Fatalf("helper: %q, %v", line, err)
	}

	l := &Locks{Dir: dir, EndpointWait: 200 * time.Millisecond}
	_, err = l.Endpoint(context.Background(), "shared:22:me")
	if !errors.Is(err, ErrLockBusy) || !strings.Contains(err.Error(), "busy in another rossh process") {
		t.Fatalf("while the other process holds it: got %v", err)
	}

	// The helper exits without unlocking; the lock goes with the process.
	stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper exit: %v", err)
	}
	l.EndpointWait = 5 * time.Second
	unlock, err := l.Endpoint(context.Background(), "shared:22:me")
	if err != nil {
		t.Fatalf("after the other process exited: %v", err)
	}
	unlock()
}

func TestNamedLockBusyInOtherHolder(t *testing.T) {
	dir := t.TempDir()
	gui := &Locks{Dir: dir}
	cli := &Locks{Dir: dir, JobWait: 100 * time.Millisecond}
	unlock, err := gui.Named(context.Background(), "key-removals")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Named(context.Background(), "key-removals"); !errors.Is(err, ErrLockBusy) {
		t.Fatalf("second holder: got %v, want ErrLockBusy", err)
	}
	// Another name, and a job with the same name, are other locks.
	other, err := cli.Named(context.Background(), "account-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	other()
	job, err := cli.Job(context.Background(), "key-removals")
	if err != nil {
		t.Fatal(err)
	}
	job()
	unlock()
	again, err := cli.Named(context.Background(), "key-removals")
	if err != nil {
		t.Fatalf("after release: %v", err)
	}
	again()
}
