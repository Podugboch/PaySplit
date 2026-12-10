package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Phase 19 §24: the supervisor must forward platform SIGTERM to BOTH
// children (so the API drains HTTP and the worker finishes in-flight
// job writes lease-safely), then exit cleanly when both children exit
// cleanly. Fake children are shell scripts that record SIGTERM.
func TestSupervisorForwardsSIGTERMToBothChildren(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "supervisor")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build supervisor: %v\n%s", err, out)
	}
	mkChild := func(name string) string {
		marker := filepath.Join(dir, name+".term")
		script := filepath.Join(dir, name+".sh")
		body := "#!/bin/sh\n" +
			"trap 'echo term > " + marker + "; exit 0' TERM\n" +
			"while true; do sleep 0.05; done\n"
		if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		return script
	}
	markers := []string{filepath.Join(dir, "api.term"), filepath.Join(dir, "worker.term")}
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"API_BIN="+mkChild("api"),
		"WORKER_BIN="+mkChild("worker"),
		"SUPERVISOR_GRACE=5s",
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Give children time to install traps, then signal the supervisor.
	time.Sleep(500 * time.Millisecond)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("supervisor exited with error after clean child shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("supervisor did not exit within 10s of SIGTERM")
	}
	for _, m := range markers {
		if _, err := os.Stat(m); err != nil {
			t.Fatalf("child did not receive SIGTERM (missing %s): %v", m, err)
		}
	}
}

// Phase 19 §24: if one child dies on its own, the supervisor must bring
// the unit down (terminate the sibling) and exit non-zero so the
// platform restarts both together — never a half-running deployment.
func TestSupervisorTerminatesSiblingWhenChildExits(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "supervisor")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build supervisor: %v\n%s", err, out)
	}
	siblingMarker := filepath.Join(dir, "sibling.term")
	sibling := filepath.Join(dir, "sibling.sh")
	body := "#!/bin/sh\n" +
		"trap 'echo term > " + siblingMarker + "; exit 0' TERM\n" +
		"while true; do sleep 0.05; done\n"
	if err := os.WriteFile(sibling, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	failer := filepath.Join(dir, "failer.sh")
	if err := os.WriteFile(failer, []byte("#!/bin/sh\nsleep 0.3\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(),
		"API_BIN="+failer,
		"WORKER_BIN="+sibling,
		"SUPERVISOR_GRACE=5s",
	)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("supervisor exited 0 although a child failed")
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("supervisor did not exit within 10s of child failure")
	}
	if _, err := os.Stat(siblingMarker); err != nil {
		t.Fatalf("sibling was not terminated when the other child exited: %v", err)
	}
}
