package kyc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// fakeBytidSvc emulates the documented Bytid envelope and sandbox rules:
// id_number ending 00 -> not_found, 99 -> failed, 98 -> verified but face
// not_matched, anything else -> verified "ADAEZE TEST OKAFOR" (1990-01-15).
type fakeBytidSvc struct {
	mu       sync.Mutex
	server   *httptest.Server
	delay    time.Duration
	requests []string
	authSeen []string
	byRef    map[string]map[string]any
	sessions map[string]map[string]any
	seq      int
}

func newFakeBytidSvc(t *testing.T) *fakeBytidSvc {
	t.Helper()
	f := &fakeBytidSvc{byRef: map[string]map[string]any{}, sessions: map[string]map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/identity/", f.handleIdentity)
	mux.HandleFunc("/v1/liveness/sessions", f.handleCreateSession)
	mux.HandleFunc("/v1/liveness/sessions/", f.handleSession)
	mux.HandleFunc("/v1/verifications", f.handleListVerifications)
	mux.HandleFunc("/v1/verifications/", f.handleGetVerification)
	mux.HandleFunc("/v1/kyc/requests", f.handleCreateLink)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeBytidSvc) client() *BytidClient {
	c := NewBytidClient(f.server.URL+"/v1", "uvk_test_secret", nil)
	c.maxAttempts = 2
	c.backoff = []time.Duration{time.Millisecond}
	return c
}

func writeEnvelope(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": status < 400, "data": data, "request_id": "req_test"})
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":    false,
		"error":      map[string]any{"code": code, "message": msg, "details": []string{"test detail"}},
		"request_id": "req_test",
	})
}

func (f *fakeBytidSvc) guard(w http.ResponseWriter, r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	f.mu.Lock()
	f.authSeen = append(f.authSeen, auth)
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	delay := f.delay
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if auth != "Bearer uvk_test_secret" {
		writeError(w, http.StatusUnauthorized, "invalid_api_key", "Invalid API key.")
		return false
	}
	return true
}

func sandboxRecord(idNumber string, first, last, dob string) (status string, rec map[string]any, matches map[string]*bool) {
	suffix := idNumber[len(idNumber)-2:]
	matches = map[string]*bool{}
	set := func(k string, sent, want string) {
		if sent == "" {
			matches[k] = nil
			return
		}
		b := strings.EqualFold(sent, want)
		matches[k] = &b
	}
	set("first_name", first, "Adaeze")
	set("last_name", last, "Okafor")
	set("date_of_birth", dob, "1990-01-15")
	switch suffix {
	case "00":
		return "not_found", nil, matches
	case "99":
		return "failed", nil, matches
	}
	rec = map[string]any{
		"first_name": "ADAEZE", "middle_name": "TEST", "last_name": "OKAFOR",
		"full_name": "ADAEZE TEST OKAFOR", "date_of_birth": "15-Jan-1990",
		"gender": "Female", "phone_number": "08000000000",
	}
	return "verified", rec, matches
}

func (f *fakeBytidSvc) handleIdentity(w http.ResponseWriter, r *http.Request) {
	if !f.guard(w, r) {
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var req map[string]any
	_ = json.Unmarshal(raw, &req)
	idNumber, _ := req["id_number"].(string)
	first, _ := req["first_name"].(string)
	last, _ := req["last_name"].(string)
	dob, _ := req["dob"].(string)
	ref, _ := req["reference"].(string)

	facePath := strings.HasSuffix(r.URL.Path, "/face-match")
	livenessID, _ := req["liveness_session_id"].(string)
	_, hasSelfie := req["selfie_image"]

	f.mu.Lock()
	if ref != "" {
		if _, dup := f.byRef[ref]; dup {
			f.mu.Unlock()
			writeError(w, http.StatusConflict, "duplicate_reference", "Reference already used.")
			return
		}
	}
	// Liveness-session face matches require a passed session.
	liveness := "not_checked"
	if livenessID != "" {
		sess, ok := f.sessions[livenessID]
		if !ok || sess["status"] != "passed" {
			f.mu.Unlock()
			writeError(w, 422, "liveness_not_usable", "Liveness session not usable.")
			return
		}
		liveness = "passed"
	}
	f.seq++
	vid := fmt.Sprintf("11111111-1111-4111-8111-%012d", f.seq)
	f.mu.Unlock()

	status, rec, matches := sandboxRecord(idNumber, first, last, dob)
	var face any
	if facePath {
		fmStatus := "matched"
		if strings.HasSuffix(idNumber, "98") {
			fmStatus = "not_matched"
		}
		face = map[string]any{"status": fmStatus, "score": 92, "liveness": liveness}
	}
	masked := idNumber[:3] + "*****" + idNumber[len(idNumber)-3:]
	obj := map[string]any{
		"id": vid, "reference": ref, "type": "bvn", "service": "bvn",
		"environment": "test", "status": status, "message": "ok",
		"id_number": masked, "field_matches": matches, "face_match": face,
		"duplicate_check": nil, "aml_screening": nil, "data": rec,
		"amount_charged": 0, "currency": "NGN", "created_at": "2026-09-27T10:00:00.000Z",
	}
	if hasSelfie || livenessID != "" {
		obj["service"] = "bvn_face_match"
	}
	f.mu.Lock()
	if ref != "" {
		f.byRef[ref] = obj
	}
	f.mu.Unlock()
	writeEnvelope(w, http.StatusOK, obj)
}

func (f *fakeBytidSvc) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	if !f.guard(w, r) {
		return
	}
	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.mu.Lock()
	f.seq++
	id := fmt.Sprintf("22222222-2222-4222-8222-%012d", f.seq)
	ref, _ := req["reference"].(string)
	sess := map[string]any{
		"id": id, "reference": ref, "environment": "test", "status": "pending",
		"live": false, "attempts": 0, "max_attempts": 3, "usable_for_face_match": false,
		"url": "https://verify.example/liveness/" + id, "amount_charged": 0,
		"expires_at": "2026-09-27T10:30:00.000Z", "created_at": "2026-09-27T10:00:00.000Z",
	}
	f.sessions[id] = sess
	f.mu.Unlock()
	writeEnvelope(w, http.StatusOK, sess)
}

func (f *fakeBytidSvc) handleSession(w http.ResponseWriter, r *http.Request) {
	if !f.guard(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/liveness/sessions/")
	id := rest
	var sess map[string]any
	f.mu.Lock()
	if strings.HasSuffix(rest, "/simulate") {
		id = strings.TrimSuffix(rest, "/simulate")
		sess = f.sessions[id]
		if sess != nil {
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			outcome, _ := req["outcome"].(string)
			sess["status"] = outcome
			sess["live"] = outcome == "passed"
			sess["usable_for_face_match"] = outcome == "passed"
			sess["attempts"] = 1
		}
	} else {
		sess = f.sessions[id]
	}
	f.mu.Unlock()
	if sess == nil {
		writeError(w, http.StatusNotFound, "not_found", "Unknown liveness session.")
		return
	}
	writeEnvelope(w, http.StatusOK, sess)
}

func (f *fakeBytidSvc) handleListVerifications(w http.ResponseWriter, r *http.Request) {
	if !f.guard(w, r) {
		return
	}
	ref := r.URL.Query().Get("reference")
	f.mu.Lock()
	obj := f.byRef[ref]
	f.mu.Unlock()
	items := []any{}
	if obj != nil {
		// Lists never include the record.
		cp := map[string]any{}
		for k, v := range obj {
			if k != "data" {
				cp[k] = v
			}
		}
		cp["data"] = nil
		items = append(items, cp)
	}
	writeEnvelope(w, http.StatusOK, map[string]any{
		"items":      items,
		"pagination": map[string]any{"page": 1, "per_page": 1, "total": len(items), "total_pages": 1},
	})
}

func (f *fakeBytidSvc) handleGetVerification(w http.ResponseWriter, r *http.Request) {
	if !f.guard(w, r) {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/v1/verifications/")
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, obj := range f.byRef {
		if obj["id"] == id {
			writeEnvelope(w, http.StatusOK, obj)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "Unknown verification id.")
}

func (f *fakeBytidSvc) handleCreateLink(w http.ResponseWriter, r *http.Request) {
	if !f.guard(w, r) {
		return
	}
	var req map[string]any
	_ = json.NewDecoder(r.Body).Decode(&req)
	writeEnvelope(w, http.StatusOK, map[string]any{
		"id": uuid.NewString(), "reference": req["reference"], "status": "pending",
		"url": "https://verify.example/kyc/abc", "amount_charged": 0,
	})
}

func TestBytidBVNVerifiedAndAuthHeader(t *testing.T) {
	f := newFakeBytidSvc(t)
	c := f.client()
	id, err := c.VerifyBVN(context.Background(), VerificationRequest{
		IDNumber: "22212345678", FirstName: "Adaeze", LastName: "Okafor", DOB: "1990-01-15", Reference: "ref-bvn-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if id.Status != "verified" {
		t.Fatalf("status %q", id.Status)
	}
	if id.FullName != "ADAEZE TEST OKAFOR" || id.MaskedIDNumber != "222*****678" {
		t.Fatalf("unexpected identity %+v", id)
	}
	for field, want := range map[string]bool{"first_name": true, "last_name": true, "date_of_birth": true} {
		if got := id.FieldMatches[field]; got == nil || *got != want {
			t.Fatalf("field_matches[%s] = %v", field, got)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.authSeen) == 0 || f.authSeen[0] != "Bearer uvk_test_secret" {
		t.Fatalf("auth header not bearer: %v", f.authSeen)
	}
}

func TestBytidInvalidCredentials(t *testing.T) {
	f := newFakeBytidSvc(t)
	c := NewBytidClient(f.server.URL+"/v1", "uvk_test_wrong", nil)
	_, err := c.VerifyBVN(context.Background(), VerificationRequest{IDNumber: "22212345678", Reference: "ref-bad"})
	var be *BytidError
	if !errors.As(err, &be) || be.StatusCode != 401 || be.Code != "invalid_api_key" {
		t.Fatalf("want 401 invalid_api_key, got %v", err)
	}
	if strings.Contains(err.Error(), "22212345678") {
		t.Fatal("error leaked identity number")
	}
}

func TestBytidSandboxOutcomes(t *testing.T) {
	f := newFakeBytidSvc(t)
	c := f.client()
	cases := map[string]string{
		"22212345600": "not_found",
		"22212345699": "failed",
		"22212345678": "verified",
	}
	for num, want := range cases {
		id, err := c.VerifyBVN(context.Background(), VerificationRequest{IDNumber: num, Reference: "ref-" + num})
		if err != nil {
			t.Fatal(num, err)
		}
		if id.Status != want {
			t.Fatalf("%s: got %q want %q", num, id.Status, want)
		}
	}
	// NIN ends in 97: verified as the second sandbox person at Bytid; our
	// fake returns the standard sandbox record, so assert verified only.
	nin, err := c.VerifyNIN(context.Background(), VerificationRequest{IDNumber: "12345678901", Reference: "ref-nin-1"})
	if err != nil || nin.Status != "verified" {
		t.Fatalf("nin: %v %+v", err, nin)
	}
}

func TestBytidFieldMismatchReported(t *testing.T) {
	f := newFakeBytidSvc(t)
	c := f.client()
	id, err := c.VerifyBVN(context.Background(), VerificationRequest{
		IDNumber: "22212345678", FirstName: "Wrong", LastName: "Okafor", Reference: "ref-mismatch",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := id.FieldMatches["first_name"]; got == nil || *got {
		t.Fatalf("expected first_name mismatch false, got %v", got)
	}
	dec, _ := mapOutcome(id, false)
	if dec != outcomeRejected {
		t.Fatalf("mismatched fields must map to rejected, got %v", dec)
	}
}

func TestBytidFaceMatchSelfieAndLiveness(t *testing.T) {
	f := newFakeBytidSvc(t)
	c := f.client()

	// Selfie face match: matched, liveness not_checked.
	id, err := c.VerifyBVNFaceMatch(context.Background(), VerificationRequest{
		IDNumber: "22212345678", Reference: "ref-face-1", SelfieImage: "ZmFrZQ==",
	})
	if err != nil {
		t.Fatal(err)
	}
	if id.FaceMatch == nil || id.FaceMatch.Status != "matched" || id.FaceMatch.Liveness != "not_checked" {
		t.Fatalf("unexpected face_match %+v", id.FaceMatch)
	}
	if dec, live := mapOutcome(id, true); dec != outcomeSuccess || live {
		t.Fatalf("selfie match: dec=%v live=%v", dec, live)
	}

	// Sandbox suffix 98: verified record but face not matched.
	id, err = c.VerifyBVNFaceMatch(context.Background(), VerificationRequest{
		IDNumber: "22212345998", Reference: "ref-face-2", SelfieImage: "ZmFrZQ==",
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec, _ := mapOutcome(id, true); dec != outcomeRejected {
		t.Fatalf("not_matched must reject, got %v", dec)
	}

	// Liveness session flow: create, simulate passed, face-match with it.
	sess, err := c.CreateLivenessSession(context.Background(), CreateLivenessRequest{Reference: "live-ref-1"})
	if err != nil {
		t.Fatal(err)
	}
	if sess.Status != "pending" || sess.URL == "" {
		t.Fatalf("session %+v", sess)
	}
	// Pending session is not usable.
	_, err = c.VerifyBVNFaceMatch(context.Background(), VerificationRequest{
		IDNumber: "22212345678", Reference: "ref-face-3", LivenessSessionID: sess.ID,
	})
	var be *BytidError
	if !errors.As(err, &be) || be.Code != "liveness_not_usable" {
		t.Fatalf("pending session: want liveness_not_usable, got %v", err)
	}
	passed, err := c.SimulateLivenessSession(context.Background(), sess.ID, "passed", "")
	if err != nil || passed.Status != "passed" {
		t.Fatalf("simulate: %v %+v", err, passed)
	}
	id, err = c.VerifyBVNFaceMatch(context.Background(), VerificationRequest{
		IDNumber: "22212345678", Reference: "ref-face-4", LivenessSessionID: sess.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec, live := mapOutcome(id, true); dec != outcomeSuccess || !live {
		t.Fatalf("liveness face match: dec=%v live=%v id=%+v", dec, live, id)
	}
	got, err := c.GetLivenessSession(context.Background(), sess.ID)
	if err != nil || got.Status != "passed" {
		t.Fatalf("get session: %v %+v", err, got)
	}
}

func TestBytidSimulateSandboxOnly(t *testing.T) {
	f := newFakeBytidSvc(t)
	live := NewBytidClient(f.server.URL+"/v1", "uvk_live_secret", nil)
	_, err := live.SimulateLivenessSession(context.Background(), "x", "passed", "")
	if !errors.Is(err, ErrSandboxOnly) {
		t.Fatalf("want ErrSandboxOnly, got %v", err)
	}
}

func TestBytidDuplicateReferenceRecovery(t *testing.T) {
	f := newFakeBytidSvc(t)
	c := f.client()
	req := VerificationRequest{IDNumber: "22212345678", Reference: "ref-dup-1"}
	first, err := c.VerifyBVN(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.VerifyBVN(context.Background(), req)
	if err != nil {
		t.Fatalf("duplicate reference should recover original: %v", err)
	}
	if second.ProviderID != first.ProviderID || second.Status != "verified" {
		t.Fatalf("recovered %+v want id %s", second, first.ProviderID)
	}
}

func TestBytidTimeout(t *testing.T) {
	f := newFakeBytidSvc(t)
	f.mu.Lock()
	f.delay = 300 * time.Millisecond
	f.mu.Unlock()
	c := NewBytidClient(f.server.URL+"/v1", "uvk_test_secret", &http.Client{Timeout: 20 * time.Millisecond})
	_, err := c.VerifyBVN(context.Background(), VerificationRequest{IDNumber: "22212345678", Reference: "ref-timeout"})
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if strings.Contains(err.Error(), "22212345678") {
		t.Fatal("timeout error leaked identity number")
	}
}

func TestBytidVerificationLinkClient(t *testing.T) {
	f := newFakeBytidSvc(t)
	link, err := f.client().CreateVerificationLink(context.Background(), "cust-1", "Ada", "", "", []string{"bvn", "nin"})
	if err != nil || link.URL == "" {
		t.Fatalf("link: %v %+v", err, link)
	}
}

func TestMapOutcomeTable(t *testing.T) {
	fls := false
	matched := &FaceMatch{Status: "matched", Liveness: "passed"}
	notMatched := &FaceMatch{Status: "not_matched", Liveness: "passed"}
	unavail := &FaceMatch{Status: "unavailable", Liveness: "not_checked"}
	cases := []struct {
		name        string
		id          *Identity
		requireFace bool
		want        outcome
		wantLive    bool
	}{
		{"verified plain", &Identity{Status: "verified"}, false, outcomeSuccess, false},
		{"verified face matched live", &Identity{Status: "verified", FaceMatch: matched}, true, outcomeSuccess, true},
		{"verified face not matched", &Identity{Status: "verified", FaceMatch: notMatched}, true, outcomeRejected, false},
		{"verified face unavailable", &Identity{Status: "verified", FaceMatch: unavail}, true, outcomeFailed, false},
		{"verified face required but absent", &Identity{Status: "verified"}, true, outcomeFailed, false},
		{"not found", &Identity{Status: "not_found"}, false, outcomeRejected, false},
		{"provider failed", &Identity{Status: "failed"}, false, outcomeFailed, false},
		{"unknown status", &Identity{Status: ""}, false, outcomeFailed, false},
		{"nil identity", nil, false, outcomeFailed, false},
		{"field mismatch", &Identity{Status: "verified", FieldMatches: map[string]*bool{"first_name": &fls}}, false, outcomeRejected, false},
		{"field null ok", &Identity{Status: "verified", FieldMatches: map[string]*bool{"first_name": nil}}, false, outcomeSuccess, false},
		{"duplicate flagged", &Identity{Status: "verified", DuplicateCheck: &DuplicateCheck{Status: "flagged"}}, true, outcomeRejected, false},
		{"duplicate clear", &Identity{Status: "verified", FaceMatch: matched, DuplicateCheck: &DuplicateCheck{Status: "clear"}}, true, outcomeSuccess, true},
	}
	for _, tc := range cases {
		got, live := mapOutcome(tc.id, tc.requireFace)
		if got != tc.want || live != tc.wantLive {
			t.Fatalf("%s: got (%v,%v) want (%v,%v)", tc.name, got, live, tc.want, tc.wantLive)
		}
	}
}

func TestTierForOutcome(t *testing.T) {
	if got := tierForOutcome(IDTypeBVN, 0, true); got != 3 {
		t.Fatalf("BVN+liveness = %d, want 3", got)
	}
	if got := tierForOutcome(IDTypeBVN, 0, false); got != 1 {
		t.Fatalf("BVN selfie-only = %d, want 1 (no liveness proof)", got)
	}
	if got := tierForOutcome(IDTypeNIN, 0, true); got != 2 {
		t.Fatalf("NIN+liveness = %d, want 2", got)
	}
	if got := tierForOutcome(IDTypeNIN, 0, false); got != 1 {
		t.Fatalf("NIN plain = %d, want 1", got)
	}
	if got := tierForOutcome(IDTypeLiveness, 2, true); got != 3 {
		t.Fatalf("liveness after BVN = %d, want 3", got)
	}
}

func TestVerifyBytidSignature(t *testing.T) {
	body := []byte(`{"id":"evt_1","type":"liveness.completed","data":{}}`)
	secret := "whsec_test"
	now := time.Now()
	header := SignBytidWebhook(body, secret, now)
	if !verifyBytidSignature(body, header, secret, now) {
		t.Fatal("valid signature rejected")
	}
	if verifyBytidSignature(append(body, ' '), header, secret, now) {
		t.Fatal("tampered body accepted")
	}
	if verifyBytidSignature(body, header, "wrong-secret", now) {
		t.Fatal("wrong secret accepted")
	}
	old := SignBytidWebhook(body, secret, now.Add(-10*time.Minute))
	if verifyBytidSignature(body, old, secret, now) {
		t.Fatal("expired signature accepted")
	}
	future := SignBytidWebhook(body, secret, now.Add(10*time.Minute))
	if verifyBytidSignature(body, future, secret, now) {
		t.Fatal("future signature accepted")
	}
	for _, bad := range []string{"", "v1=abc", "t=abc,v1=def", "t=123,v1=nothex"} {
		if verifyBytidSignature(body, bad, secret, now) {
			t.Fatalf("malformed header accepted: %q", bad)
		}
	}
}
