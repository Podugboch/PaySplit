package tests

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Podugboch/PaySplit/internal/database"
	"github.com/Podugboch/PaySplit/internal/testsupport"
	"github.com/Podugboch/PaySplit/migrations"
	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/google/uuid"
)

// Phase 8 process-level tests (gated like TestProcessCrashRecovery).
// These use REAL OS processes against isolated embedded PostgreSQL.

// API process SIGKILL + restart: stateless API recovers from the same DB;
// previously issued access token still authenticates (DB-backed tier
// checks), and a fresh login works.
func TestPhase8APIProcessKillRestart(t *testing.T) {
	if os.Getenv("PAYSplit_PROCESS_CRASH_TEST") != "1" {
		t.Skip("set PAYSplit_PROCESS_CRASH_TEST=1 for process-level tests")
	}
	ctx := context.Background()
	dsn, pool, stopPG, err := testsupport.StartPostgresProcess()
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	defer stopPG()
	defer pool.Close()

	binDir := t.TempDir()
	workDir := t.TempDir()
	apiBin := filepath.Join(binDir, "paysplit-api")
	build := exec.CommandContext(ctx, "go", "build", "-o", apiBin, "./cmd/api")
	build.Dir = repoRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build api: %v\n%s", err, out)
	}
	ps := newFakePaystack(t)
	bt := newFakeBytid(t)
	mn := newFakeMonnify(t)
	apiPort := freeTCPPort(t)
	env := subprocessEnv(dsn, apiPort, ps.server.URL, bt.server.URL, mn.server.URL)
	baseURL := fmt.Sprintf("http://127.0.0.1:%d", apiPort)

	apiSeq := 0
	startAPI := func() *exec.Cmd {
		apiSeq++
		cmd := exec.Command(apiBin)
		cmd.Dir = workDir
		cmd.Env = env
		logFile, err := os.Create(filepath.Join(binDir, fmt.Sprintf("api%d.log", apiSeq)))
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdout = logFile
		cmd.Stderr = logFile
		if err := cmd.Start(); err != nil {
			t.Fatalf("start api: %v", err)
		}
		t.Cleanup(func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			logFile.Close()
		})
		return cmd
	}

	proc := startAPI()
	waitHTTP(t, baseURL+"/healthz", 30*time.Second, binDir, "api1")
	token, userID := apiRegisterLogin(t, baseURL, "phase8-api-kill@example.com")
	if _, err := pool.Pool.Exec(ctx, `UPDATE users SET kyc_tier=3, kyc_status='verified' WHERE id=$1`, userID); err != nil {
		t.Fatal(err)
	}
	vaResp := apiDo(t, baseURL, "POST", "/v1/payments/virtual-account", token, map[string]any{}, http.StatusCreated)
	acct1 := vaResp["data"].(map[string]any)["account_number"].(string)

	// SIGKILL the API process mid-flight (no graceful shutdown).
	if err := proc.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = proc.Wait()
	t.Logf("api pid=%d SIGKILLed; restarting", proc.Process.Pid)

	proc2 := startAPI()
	waitHTTP(t, baseURL+"/healthz", 30*time.Second, binDir, "api2")
	// Previously issued access token still works (stateless JWT + DB tier).
	va2 := apiDo(t, baseURL, "GET", "/v1/payments/virtual-account", token, nil, http.StatusOK)
	if va2["data"].(map[string]any)["account_number"] != acct1 {
		t.Fatalf("account after restart mismatch: %v vs %s", va2["data"], acct1)
	}
	// Fresh login also works.
	apiDo(t, baseURL, "POST", "/v1/auth/login", "", map[string]any{
		"email": "phase8-api-kill@example.com", "password": testPassword,
	}, http.StatusOK)
	_ = proc2
}

// Database process interruption: SIGKILL the embedded PostgreSQL server,
// restart it on the same data directory with a new port, and verify data
// (sentinel user + migration version) survived.
func TestPhase8DatabaseProcessInterruption(t *testing.T) {
	if os.Getenv("PAYSplit_PROCESS_CRASH_TEST") != "1" {
		t.Skip("set PAYSplit_PROCESS_CRASH_TEST=1 for process-level tests")
	}
	root := t.TempDir()
	cachePath := filepath.Join(root, "cache")
	dataPath := filepath.Join(root, "data")
	runtimePath := filepath.Join(root, "runtime")
	start := func(port int) *embeddedpostgres.EmbeddedPostgres {
		cfg := embeddedpostgres.DefaultConfig().
			Port(uint32(port)).
			Database("postgres").
			Username("postgres").
			Password("postgres").
			RuntimePath(runtimePath).
			DataPath(dataPath).
			CachePath(cachePath).
			Logger(nil)
		pg := embeddedpostgres.NewDatabase(cfg)
		if err := pg.Start(); err != nil {
			t.Fatalf("start pg: %v", err)
		}
		return pg
	}
	ctx := context.Background()
	port1 := freeTCPPort(t)
	pg1 := start(port1)
	dsn1 := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port1)
	if err := database.Migrate(ctx, dsn1, migrations.FS); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool1, err := database.Open(ctx, dsn1, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	sentinel := "phase8-dbkill-" + uuid.NewString()[:8] + "@example.com"
	if _, err := pool1.Pool.Exec(ctx, `INSERT INTO users (email, password_hash, first_name, last_name) VALUES ($1,'x','DB','Kill')`, sentinel); err != nil {
		t.Fatalf("seed: %v", err)
	}
	pool1.Close()

	// SIGKILL the postgres postmaster process (abrupt interruption).
	pidBytes, err := os.ReadFile(filepath.Join(dataPath, "postmaster.pid"))
	if err != nil {
		t.Fatalf("read postmaster pid: %v", err)
	}
	pid, _ := strconv.Atoi(strings.Fields(string(pidBytes))[0])
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatalf("kill postgres %d: %v", pid, err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); err != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = pg1.Stop() // best-effort cleanup of the dead instance handle

	port2 := freeTCPPort(t)
	pg2 := start(port2)
	defer func() { _ = pg2.Stop() }()
	dsn2 := fmt.Sprintf("postgres://postgres:postgres@127.0.0.1:%d/postgres?sslmode=disable", port2)
	pool2, err := database.Open(ctx, dsn2, 4, 1)
	if err != nil {
		t.Fatalf("reopen after kill: %v", err)
	}
	defer pool2.Close()
	var found int
	if err := pool2.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE email=$1`, sentinel).Scan(&found); err != nil {
		t.Fatal(err)
	}
	if found != 1 {
		t.Fatalf("sentinel after DB kill/restart = %d, want 1 (data survived)", found)
	}
	if v, err := database.MigrationVersion(ctx, dsn2, migrations.FS); err != nil || v < 12 {
		t.Fatalf("migration version after restart = %d err=%v, want >=12", v, err)
	}
}
