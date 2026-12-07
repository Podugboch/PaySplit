package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Phase 8 controlled performance test (gated; never runs in the default
// suite). Runs against the in-process harness API backed by the isolated
// shared test PostgreSQL and fake providers — no external calls.
//
//	PAYSplit_LOAD_TEST=1 go test ./tests/ -run TestPhase8Load -v -count=1
func TestPhase8Load(t *testing.T) {
	if os.Getenv("PAYSplit_LOAD_TEST") != "1" {
		t.Skip("set PAYSplit_LOAD_TEST=1 for the Phase 8 load test")
	}
	h := newHarness(t)
	token, _, userID := h.registerAndLogin("load-main@example.com")
	_ = userID

	type result struct {
		name      string
		total     int
		ok        int
		statuses  map[int]int
		dur       time.Duration
		latencies []time.Duration
	}
	run := func(name string, workers, perWorker int, fn func(i int) int) result {
		res := result{name: name, statuses: map[int]int{}}
		var mu sync.Mutex
		start := time.Now()
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					idx := w*perWorker + i
					s := time.Now()
					status := fn(idx)
					lat := time.Since(s)
					mu.Lock()
					res.total++
					res.statuses[status]++
					res.latencies = append(res.latencies, lat)
					if status >= 200 && status < 300 {
						res.ok++
					}
					mu.Unlock()
				}
			}(w)
		}
		wg.Wait()
		res.dur = time.Since(start)
		return res
	}
	report := func(res result) {
		sorted := append([]time.Duration(nil), res.latencies...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		pct := func(p float64) time.Duration {
			if len(sorted) == 0 {
				return 0
			}
			idx := int(float64(len(sorted))*p) - 1
			if idx < 0 {
				idx = 0
			}
			if idx >= len(sorted) {
				idx = len(sorted) - 1
			}
			return sorted[idx]
		}
		errRate := 0.0
		if res.total > 0 {
			errRate = 100 * float64(res.total-res.ok) / float64(res.total)
		}
		rps := 0.0
		if res.dur > 0 {
			rps = float64(res.total) / res.dur.Seconds()
		}
		t.Logf("LOAD name=%s total=%d ok=%d statuses=%v wall=%s rps=%.1f err%%=%.2f median=%s p95=%s p99=%s max=%s",
			res.name, res.total, res.ok, res.statuses, res.dur.Round(time.Millisecond), rps, errRate,
			pct(0.50).Round(time.Microsecond), pct(0.95).Round(time.Microsecond), pct(0.99).Round(time.Microsecond), sorted[len(sorted)-1].Round(time.Microsecond))
	}

	client := &http.Client{Timeout: 10 * time.Second}
	doReq := func(method, path string, body any, tok string, extra map[string]string) int {
		var reader io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			reader = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(h.ctx, method, h.server.URL+path, reader)
		if err != nil {
			return 0
		}
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	var rssBefore, rssAfter uint64
	readRSS := func() uint64 {
		data, err := os.ReadFile("/proc/self/status")
		if err != nil {
			return 0
		}
		var v uint64
		for _, line := range bytes.Split(data, []byte("\n")) {
			if bytes.HasPrefix(line, []byte("VmRSS:")) {
				fmt.Sscanf(string(line), "VmRSS: %d kB", &v)
			}
		}
		return v
	}
	cpuSecs := func() float64 {
		var ru syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
			return 0
		}
		return float64(ru.Utime.Sec+ru.Stime.Sec) + float64(ru.Utime.Usec+ru.Stime.Usec)/1e6
	}
	cpuBefore := cpuSecs()
	rssBefore = readRSS()
	poolBefore := h.app.DB.Pool.Stat()
	t.Logf("LOAD pool_before acquire=%d idle=%d total=%d constructing=%d max=%d acquired=%d", poolBefore.AcquireCount(), poolBefore.IdleConns(), poolBefore.TotalConns(), poolBefore.ConstructingConns(), poolBefore.MaxConns(), poolBefore.AcquiredConns())

	// 1) Concurrent authentication: 100 logins, 20 workers.
	loginRes := run("login", 20, 5, func(i int) int {
		return doReq("POST", "/v1/auth/login", map[string]any{
			"email": "load-main@example.com", "password": testPassword,
		}, "", nil)
	})
	report(loginRes)
	if loginRes.ok != loginRes.total {
		t.Fatalf("login scenario: ok=%d total=%d statuses=%v", loginRes.ok, loginRes.total, loginRes.statuses)
	}

	// 2) Concurrent wallet reads: 400 reads, 20 workers.
	walletRes := run("wallet-list", 20, 20, func(i int) int {
		return doReq("GET", "/v1/wallets", nil, token, nil)
	})
	report(walletRes)
	if walletRes.ok != walletRes.total {
		t.Fatalf("wallet scenario: ok=%d total=%d statuses=%v", walletRes.ok, walletRes.total, walletRes.statuses)
	}

	// 3) Beneficiary creation: 40 distinct creations, 10 workers.
	benRes := run("beneficiary-create", 10, 4, func(i int) int {
		return doReq("POST", "/v1/beneficiaries", map[string]any{
			"name": fmt.Sprintf("Load Ben %d", i), "bank_code": "058", "bank_name": "Test Bank",
			"account_number": fmt.Sprintf("01%08d", i),
		}, token, nil)
	})
	report(benRes)

	// 4) Beneficiary reads under the created set.
	benListRes := run("beneficiary-list", 20, 10, func(i int) int {
		return doReq("GET", "/v1/beneficiaries", nil, token, nil)
	})
	report(benListRes)

	// 5) Duplicate requests: 20 concurrent creates of the SAME account
	// (duplicate-protection probe; record distribution, don't assume).
	var dupOK atomic.Int64
	dupRes := run("beneficiary-duplicate-create", 20, 1, func(i int) int {
		st := doReq("POST", "/v1/beneficiaries", map[string]any{
			"name": "Dup", "bank_code": "058", "bank_name": "Test Bank", "account_number": "0199999999",
		}, token, nil)
		if st >= 200 && st < 300 {
			dupOK.Add(1)
		}
		return st
	})
	report(dupRes)
	t.Logf("LOAD duplicate beneficiary creations accepted=%d/20", dupOK.Load())

	runtime.GC()
	rssAfter = readRSS()
	poolAfter := h.app.DB.Pool.Stat()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("LOAD pool_after acquire=%d idle=%d total=%d constructing=%d max=%d acquired=%d emptyAcquire=%d canceledAcquire=%d",
		poolAfter.AcquireCount(), poolAfter.IdleConns(), poolAfter.TotalConns(), poolAfter.ConstructingConns(),
		poolAfter.MaxConns(), poolAfter.AcquiredConns(), poolAfter.EmptyAcquireCount(), poolAfter.CanceledAcquireCount())
	t.Logf("LOAD memory rss_before_kb=%d rss_after_kb=%d heap_alloc_bytes=%d goroutines=%d gomaxprocs=%d cpu_seconds_in_scenarios=%.2f",
		rssBefore, rssAfter, ms.HeapAlloc, runtime.NumGoroutine(), runtime.GOMAXPROCS(0), cpuSecs()-cpuBefore)
	if loginRes.ok == 0 || walletRes.ok == 0 {
		t.Fatal("load test produced no successful requests")
	}
	// Ledger invariant after load (no financial ops ran, but assert the
	// invariant the whole suite relies on).
	h.requireLedgerBalanced()
}
