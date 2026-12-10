// Command supervisor runs the PaySplit API and worker as two supervised
// child processes inside a single container (the zero-cost Render free-tier
// topology: one web service, no paid background worker).
//
// Safety contract:
//   - SIGINT/SIGTERM from the platform is forwarded to BOTH children, so
//     each keeps its own graceful shutdown (API HTTP drain, worker job
//     drain + lease-safe completion writes).
//   - If either child exits unexpectedly, the other is terminated and the
//     supervisor exits non-zero, so the platform restarts the whole unit
//     instead of leaving a half-running deployment.
//   - After the grace period (default 45s, longer than the API shutdown
//     timeout and the worker drain timeout) any survivor is killed.
//
// The worker's durability does not depend on this process: jobs, leases,
// fencing tokens, and reconciliation state all live in PostgreSQL, so a
// supervisor/container restart resumes safely (stale leases are reclaimed
// by the worker loop after lease expiry).
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

type childResult struct {
	name string
	err  error
	code int
}

func main() {
	if err := run(); err != nil {
		log.Printf("[supervisor] ERROR %v", err)
		os.Exit(1)
	}
}

func run() error {
	apiBin := getenv("API_BIN", "/app/api")
	workerBin := getenv("WORKER_BIN", "/app/worker")
	grace := getenvDuration("SUPERVISOR_GRACE", 45*time.Second)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	children := []struct {
		name string
		bin  string
	}{
		{"api", apiBin},
		{"worker", workerBin},
	}

	results := make(chan childResult, len(children))
	cmds := make(map[string]*exec.Cmd, len(children))
	for _, ch := range children {
		// Operator-supplied paths only (env at process start or the
		// fixed /app defaults); never request-derived. Require an
		// absolute path so PATH lookup can never select the binary.
		if !filepath.IsAbs(ch.bin) {
			return fmt.Errorf("child %s path %q must be absolute", ch.name, ch.bin)
		}
		cmd := exec.Command(ch.bin) // #nosec G204 -- fixed operator-configured child paths (validated absolute above), no user input
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = nil
		if err := cmd.Start(); err != nil {
			terminateAll(cmds)
			return fmt.Errorf("start %s (%s): %w", ch.name, ch.bin, err)
		}
		cmds[ch.name] = cmd
		log.Printf("[supervisor] started %s pid=%d bin=%s", ch.name, cmd.Process.Pid, ch.bin)
		go func(name string, c *exec.Cmd) {
			err := c.Wait()
			code := exitCode(err)
			results <- childResult{name: name, err: err, code: code}
		}(ch.name, cmd)
	}

	running := len(children)
	failed := false
	terminating := false
	var graceTimer <-chan time.Time

	terminate := func(reason string) {
		if terminating {
			return
		}
		terminating = true
		log.Printf("[supervisor] terminating children (%s)", reason)
		terminateAll(cmds)
		graceTimer = time.After(grace)
	}

	for running > 0 {
		select {
		case <-ctx.Done():
			terminate("platform signal")
		case r := <-results:
			running--
			if r.err != nil {
				log.Printf("[supervisor] %s exited with error: %v", r.name, r.err)
				failed = true
			} else {
				log.Printf("[supervisor] %s exited cleanly (code %d)", r.name, r.code)
			}
			if !terminating {
				// A child stopped on its own: bring the unit down so the
				// platform restarts both together, never half of them.
				terminate(r.name + " exited first")
			}
		case <-graceTimer:
			log.Printf("[supervisor] grace period expired; killing survivors")
			killAll(cmds)
			graceTimer = nil
		}
	}

	if failed {
		return fmt.Errorf("a child process failed")
	}
	log.Printf("[supervisor] all children exited cleanly")
	return nil
}

func terminateAll(cmds map[string]*exec.Cmd) {
	for name, cmd := range cmds {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			log.Printf("[supervisor] sent SIGTERM to %s pid=%d", name, cmd.Process.Pid)
		}
	}
}

func killAll(cmds map[string]*exec.Cmd) {
	for name, cmd := range cmds {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			log.Printf("[supervisor] SIGKILL to %s pid=%d", name, cmd.Process.Pid)
		}
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getenvDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}
