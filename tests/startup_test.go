package tests

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/testsupport"
)

// TestAPIAndWorkerProcessesStart builds and runs the real cmd/api and cmd/worker
// binaries against the embedded PostgreSQL, then shuts them down gracefully.
func TestAPIAndWorkerProcessesStart(t *testing.T) {
	testsupport.ResetDB(t, sharedDB)
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	// -buildvcs=false: the test must not depend on VCS state of the
	// checkout's parent directories (spurious .git dirs break stamping).
	build := exec.Command("go", "build", "-buildvcs=false", "-o", binDir, "./cmd/api", "./cmd/worker")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build binaries: %v\n%s", err, out)
	}

	port := freeTCPPort(t)
	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"DATABASE_URL=" + sharedDSN,
		"JWT_SECRET=" + strings.Repeat("j", 48),
		"REFRESH_TOKEN_PEPPER=test-refresh-pepper",
		"APP_ENV=test",
		"EMAIL_PROVIDER=log",
		"AUTO_MIGRATE=false",
		"LOG_LEVEL=error",
	}

	// API: must answer health and readiness, then shut down on SIGTERM.
	api := exec.Command(filepath.Join(binDir, "api"))
	api.Env = append(append([]string{}, baseEnv...), fmt.Sprintf("HTTP_ADDR=127.0.0.1:%d", port))
	var apiLog bytes.Buffer
	api.Stdout, api.Stderr = &apiLog, &apiLog
	if err := api.Start(); err != nil {
		t.Fatalf("start api: %v", err)
	}
	waitForHTTP(t, fmt.Sprintf("http://127.0.0.1:%d/healthz", port), &apiLog, api)
	waitForHTTP(t, fmt.Sprintf("http://127.0.0.1:%d/readyz", port), &apiLog, api)
	stopProcess(t, api, &apiLog)

	// Worker: must stay alive while polling for jobs, then shut down cleanly.
	worker := exec.Command(filepath.Join(binDir, "worker"))
	worker.Env = baseEnv
	var workerLog bytes.Buffer
	worker.Stdout, worker.Stderr = &workerLog, &workerLog
	if err := worker.Start(); err != nil {
		t.Fatalf("start worker: %v", err)
	}
	time.Sleep(1500 * time.Millisecond)
	if err := worker.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("worker exited early: %v\n%s", err, workerLog.String())
	}
	stopProcess(t, worker, &workerLog)
}

func waitForHTTP(t *testing.T, url string, logBuf *bytes.Buffer, cmd *exec.Cmd) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	client := &http.Client{Timeout: time.Second}
	for time.Now().Before(deadline) {
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			t.Fatalf("api exited before becoming ready: %v\n%s", err, logBuf.String())
		}
		resp, err := client.Get(url)
		if err == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s\n%s", url, logBuf.String())
}

func stopProcess(t *testing.T, cmd *exec.Cmd, logBuf *bytes.Buffer) {
	t.Helper()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal process: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("process did not stop gracefully\n%s", logBuf.String())
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}
