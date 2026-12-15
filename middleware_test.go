package restless_test

// End-to-end middleware tests over real net/http. These cover the Level 2
// behaviour the shared vectors cannot reach: injection, blocking, the
// enrich cache, and the safety guarantees.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	restless "github.com/restlesshq/go"
)

// captureTransport records uploads and replies like the ingest does.
func captureTransport(reply string) (restless.Transport, func() []map[string]any) {
	var mu sync.Mutex
	var batches [][]map[string]any

	transport := func(url string, body []byte, headers map[string]string) ([]byte, error) {
		var batch []map[string]any
		if err := json.Unmarshal(body, &batch); err != nil {
			return nil, err
		}
		mu.Lock()
		batches = append(batches, batch)
		mu.Unlock()
		return []byte(reply), nil
	}
	drain := func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		var all []map[string]any
		for _, b := range batches {
			all = append(all, b...)
		}
		return all
	}
	return transport, drain
}

func newTestClient(t *testing.T, reply string) (*restless.Client, func() []map[string]any) {
	t.Helper()
	transport, drain := captureTransport(reply)
	client, err := restless.New("proj_key",
		restless.WithBaseURL("https://ingress.example"),
		restless.WithTransport(transport))
	if err != nil {
		t.Fatal(err)
	}
	// BATCH-008 drops captures under `go test`; this is the documented
	// override the setup CLI also uses.
	t.Setenv("RESTLESS_SETUP_MODE", "1")
	return client, drain
}

func TestCapturesAndRedacts(t *testing.T) {
	client, drain := newTestClient(t, `{}`)
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult {
		return restless.SetupResult{
			APIKey: restless.Mask(r.Header("Authorization")),
			Owner: &restless.Owner{ID: "ws_acme", Enrich: func(id string) restless.OwnerDetails {
				return restless.OwnerDetails{"label": "Acme", "email": "ops@acme.test"}
			}},
		}
	})

	mux := http.NewServeMux()
	mux.HandleFunc("POST /pets", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(201)
		// A big integer, to prove no lossy JSON round trip.
		_, _ = w.Write([]byte(`{"id":9007199254740993}`))
	})
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	req, _ := http.NewRequest("POST", srv.URL+"/pets?api_key=sk_secret123&page=2",
		strings.NewReader(`{"name":"Rex","password":"hunter2hunter2"}`))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("authorization", "Bearer sk_live_abcdef123456")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.Header.Get("x-request-id") == "" {
		t.Error("no x-request-id header (REQID-010)")
	}

	client.Flush()
	entries := drain()
	if len(entries) != 1 {
		t.Fatalf("expected 1 upload, got %d", len(entries))
	}
	har := entries[0]["request"].(map[string]any)["log"].(map[string]any)["entries"].([]any)[0].(map[string]any)
	hreq := har["request"].(map[string]any)

	if url := hreq["url"].(string); !strings.Contains(url, "%3CREDACTED") {
		t.Errorf("api_key not redacted in url: %s", url)
	}
	body := hreq["postData"].(map[string]any)["text"].(string)
	if !strings.Contains(body, "<REDACTED:14:ter2>") {
		t.Errorf("password not redacted: %s", body)
	}
	if strings.Contains(body, "hunter2hunter2") {
		t.Errorf("plaintext password on the wire: %s", body)
	}
	for _, h := range hreq["headers"].([]any) {
		hm := h.(map[string]any)
		if hm["name"] == "authorization" && !strings.HasPrefix(hm["value"].(string), "Bearer <REDACTED") {
			t.Errorf("authorization not redacted with scheme preserved: %v", hm["value"])
		}
	}

	// REDACT-020: nothing to redact in the response, so it is byte-identical
	// and the int64 survives.
	resBody := har["response"].(map[string]any)["content"].(map[string]any)["text"].(string)
	if resBody != `{"id":9007199254740993}` {
		t.Errorf("response body was re-serialized: %s", resBody)
	}

	group := entries[0]["group"].(map[string]any)
	if group["id"] != "ws_acme" || group["label"] != "Acme" {
		t.Errorf("group = %v", group)
	}
	// WIRE-013: always an array, even from a single string.
	if emails, ok := group["emails"].([]any); !ok || len(emails) != 1 {
		t.Errorf("emails not normalized to an array: %v", group["emails"])
	}
}

func TestEnrichRunsOncePerOwner(t *testing.T) {
	client, _ := newTestClient(t, `{}`)
	var mu sync.Mutex
	calls := 0
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult {
		return restless.SetupResult{Owner: &restless.Owner{
			ID: "ws_acme",
			Enrich: func(id string) restless.OwnerDetails {
				mu.Lock()
				calls++
				mu.Unlock()
				return restless.OwnerDetails{"label": "Acme"}
			},
		}}
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) })
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	for i := 0; i < 5; i++ {
		resp, err := http.Get(srv.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	// CACHE-001: at most once per cache key per TTL window.
	if calls != 1 {
		t.Errorf("enrich ran %d times, want 1", calls)
	}
}

func TestInjectionAndRecoveryRoundTrip(t *testing.T) {
	reply := `{"docsUrl":"https://docs.acme.test","recoveryMessages":{"404:resource":"Check the id."}}`
	client, _ := newTestClient(t, reply)
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult { return restless.SetupResult{} })

	mux := http.NewServeMux()
	mux.HandleFunc("GET /pets/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"code":"pet_not_found"}`))
	})
	mux.HandleFunc("GET /pets", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"pets":[]}`))
	})
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	get := func(path string) (*http.Response, map[string]any) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("response was not valid JSON (content-length bug?): %v", err)
		}
		return resp, out
	}

	// INJECT-006. The portal origin is learned from an upload RESPONSE, so
	// nothing has one yet. Emit the two CLI headers alone rather than a URL
	// that 404s.
	coldResp, cold := get("/pets/99")
	if got := coldResp.Header.Get("x-log-url"); got != "" {
		t.Errorf("x-log-url before the first round-trip: %q", got)
	}
	if coldResp.Header.Get("x-debug") == "" {
		t.Error("x-debug should survive a missing portal origin (INJECT-002)")
	}
	if !strings.HasPrefix(coldResp.Header.Get("x-api-feedback"), "npx restless feedback ") {
		t.Errorf("x-api-feedback should survive a missing portal origin (INJECT-006): %q",
			coldResp.Header.Get("x-api-feedback"))
	}
	if _, ok := cold["debug"]; ok {
		t.Error("no portal origin means no debug object at all (INJECT-006)")
	}

	client.Flush() // round-trips the reply, seeding the portal origin and recovery

	warmResp, warm := get("/pets/99")
	if !strings.HasPrefix(warmResp.Header.Get("x-log-url"), "https://docs.acme.test/logs/") {
		t.Errorf("x-log-url not on the portal origin: %q", warmResp.Header.Get("x-log-url"))
	}
	// The ingest base URL is an upload target, never a log-URL host.
	if strings.Contains(warmResp.Header.Get("x-log-url"), "ingress.example") {
		t.Errorf("x-log-url built on the ingest origin: %q", warmResp.Header.Get("x-log-url"))
	}
	// Both CLI headers name the same display id (INJECT-002).
	id := strings.TrimPrefix(warmResp.Header.Get("x-debug"), "npx restless debug ")
	if got := warmResp.Header.Get("x-api-feedback"); got != "npx restless feedback "+id {
		t.Errorf("x-api-feedback = %q on a 4xx, want the x-debug id %q", got, id)
	}
	debug := warm["debug"].(map[string]any)
	if !strings.HasPrefix(debug["log"].(string), "https://docs.acme.test/") {
		t.Errorf("debug.log not on the portal origin: %v", debug["log"])
	}
	recovery := debug["recovery"].(string)
	if !strings.Contains(recovery, "Check the id.") {
		t.Errorf("missing the cached recovery message: %v", recovery)
	}
	// Both URLs share one origin (INJECT-004).
	if !strings.Contains(recovery, "https://docs.acme.test/p/") {
		t.Errorf("dig-in URL not on the portal origin: %v", recovery)
	}
	if !strings.Contains(recovery, "get-pets-id.md") {
		t.Errorf("dig-in slug wrong: %v", recovery)
	}
}

// INJECT-001. An agent that got an unexpected 200 has the same question as one
// that got a 500, so the headers ship either way - but the body is untouched.
func TestInjectionHeadersOn2xxWithoutTouchingBody(t *testing.T) {
	client, _ := newTestClient(t, `{"docsUrl":"https://docs.acme.test"}`)
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult { return restless.SetupResult{} })

	mux := http.NewServeMux()
	mux.HandleFunc("GET /pets", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"pets":[]}`))
	})
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/pets")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	client.Flush() // seed the portal origin

	resp, err = http.Get(srv.URL + "/pets")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("response was not valid JSON: %v", err)
	}

	if !strings.HasPrefix(resp.Header.Get("x-log-url"), "https://docs.acme.test/logs/") {
		t.Errorf("no x-log-url on a 2xx: %q", resp.Header.Get("x-log-url"))
	}
	if resp.Header.Get("x-debug") == "" {
		t.Error("no x-debug on a 2xx")
	}
	if !strings.HasPrefix(resp.Header.Get("x-api-feedback"), "npx restless feedback ") {
		t.Errorf("no x-api-feedback on a 2xx: %q", resp.Header.Get("x-api-feedback"))
	}
	if _, ok := out["debug"]; ok {
		t.Error("a successful body is the caller's data; it must not be reshaped")
	}
}

// INJECT-002 on a response whose header block is committed before the handler
// returns: the debug headers have to be set at that moment, not at the end.
func TestInjectionHeadersOnStreamedResponse(t *testing.T) {
	client, _ := newTestClient(t, `{}`)
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult { return restless.SetupResult{} })

	mux := http.NewServeMux()
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/event-stream")
		_, _ = w.Write([]byte("data: 1\n\n"))
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte("data: 2\n\n"))
	})
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "data: 1\n\ndata: 2\n\n" {
		t.Errorf("stream body = %q", body)
	}
	id := strings.TrimPrefix(resp.Header.Get("x-debug"), "npx restless debug ")
	if id == "" || id == resp.Header.Get("x-debug") {
		t.Fatalf("no x-debug on a streamed response: %q", resp.Header.Get("x-debug"))
	}
	if got := resp.Header.Get("x-api-feedback"); got != "npx restless feedback "+id {
		t.Errorf("x-api-feedback = %q on a streamed response, want id %q", got, id)
	}
}

func TestBlockRejectsBeforeHandler(t *testing.T) {
	client, _ := newTestClient(t, `{}`)
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult {
		return restless.SetupResult{Block: &restless.Block{Status: 402, Message: "Payment required"}}
	})
	reached := false
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { reached = true })
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 402 {
		t.Errorf("status = %d, want 402", resp.StatusCode)
	}
	if reached {
		t.Error("handler ran despite Block (SETUP-004)")
	}
}

func TestPanicIsLoggedAndRepanicked(t *testing.T) {
	client, drain := newTestClient(t, `{}`)
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult { return restless.SetupResult{} })

	mux := http.NewServeMux()
	mux.HandleFunc("GET /crash", func(w http.ResponseWriter, r *http.Request) {
		frobnicate()
	})
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/crash")
	if err == nil {
		resp.Body.Close()
	}

	client.Flush()
	entries := drain()
	if len(entries) != 1 {
		t.Fatalf("a panic produced %d logs, want 1 - an unhandled crash is the "+
			"single most valuable thing to capture", len(entries))
	}
	fp, ok := entries[0]["errorFingerprint"].(map[string]any)
	if !ok {
		t.Fatal("no fingerprint on the panic log")
	}
	// FP-040: panics group by the panicking function, not per route.
	if fp["strategy"] != "stack" {
		t.Errorf("strategy = %v, want stack", fp["strategy"])
	}
	// Asserting the STRATEGY alone is not enough, and this is the assertion
	// that matters. An earlier version fingerprinted every panic to the
	// SDK's own middleware.go with a function name of "1" - still strategy
	// "stack", still green, and completely useless: every panic in the
	// process would have shared one group.
	key, _ := fp["key"].(string)
	if !strings.Contains(key, "frobnicate") {
		t.Errorf("key = %q, want the panicking function (frobnicate)", key)
	}
	if strings.Contains(key, "middleware.go") {
		t.Errorf("key = %q points at the SDK's own frame, not the customer's", key)
	}
	if !strings.Contains(entries[0]["routePattern"].(string), "/crash") {
		t.Errorf("routePattern = %v, want /crash", entries[0]["routePattern"])
	}
}

// frobnicate is a named function so the panic fingerprint has something
// recognisable to key on.
func frobnicate() {
	panic("the widget frobnicator is on fire")
}

func TestPanicInPointerReceiverMethodIsNamed(t *testing.T) {
	client, drain := newTestClient(t, `{}`)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /crash", (&crashServer{}).handle)
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/crash")
	if err == nil {
		resp.Body.Close()
	}

	client.Flush()
	entries := drain()
	if len(entries) != 1 {
		t.Fatalf("a panic produced %d logs, want 1", len(entries))
	}
	fp, ok := entries[0]["errorFingerprint"].(map[string]any)
	if !ok {
		t.Fatal("no fingerprint on the panic log")
	}
	// A real debug.Stack() from this toolchain, so a frame shape the table in
	// stack_test.go does not list still fails here.
	key, _ := fp["key"].(string)
	if !strings.HasSuffix(key, ":crashServer.handle") {
		t.Errorf("key = %q, want it to end with :crashServer.handle", key)
	}
}

type crashServer struct{}

func (s *crashServer) handle(w http.ResponseWriter, r *http.Request) {
	panic("the pointer receiver is on fire")
}

func TestSetupPanicDoesNotBreakTheRequest(t *testing.T) {
	// SAFETY-002: a broken callback must not reach handler code.
	client, _ := newTestClient(t, `{}`)
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult {
		panic("customer callback is buggy")
	})
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("request failed because of a callback panic: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestRouteResolverNormalizesServeMuxPattern(t *testing.T) {
	client, drain := newTestClient(t, `{}`)
	client.Setup(func(r *restless.RequestInfo) restless.SetupResult { return restless.SetupResult{} })
	mux := http.NewServeMux()
	mux.HandleFunc("GET /pets/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(204)
	})
	srv := httptest.NewServer(client.Middleware()(mux))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/pets/7")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	client.Flush()

	entries := drain()
	if len(entries) != 1 {
		t.Fatalf("got %d entries", len(entries))
	}
	// The method prefix must be stripped: routePattern is a PATH template.
	if got := entries[0]["routePattern"]; got != "/pets/{id}" {
		t.Errorf("routePattern = %v, want /pets/{id}", got)
	}
}

// SAFETY-007 and SAFETY-001. A 4xx/5xx is held so its body can be rewritten,
// but one past the capture limit cannot be, and it must still reach the
// client whole: it is recorded without a body, never truncated on the wire.
func TestLargeErrorBodyIsNotTruncated(t *testing.T) {
	big := strings.Repeat("x", 2*1024*1024+17)
	for _, tc := range []struct {
		name     string
		sampling restless.Sampling
		uploads  int
	}{
		{"no sampling", restless.Sampling{}, 1},
		{"dropped", restless.Sampling{Default: restless.SampleOff}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &ingest{reply: `{}`}
			client, _ := newSamplingClient(t, in, tc.sampling, 0.5)
			mux := http.NewServeMux()
			mux.HandleFunc("GET /big", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("content-type", "application/json")
				w.WriteHeader(500)
				for i := 0; i < len(big); i += 4096 {
					_, _ = w.Write([]byte(big[i:min(i+4096, len(big))]))
				}
			})
			srv := httptest.NewServer(client.Middleware()(mux))
			defer srv.Close()

			res := do(t, srv, "GET", "/big", "")
			if res.status != 500 || res.body != big {
				t.Fatalf("got %d with %d bytes, want 500 with %d", res.status, len(res.body), len(big))
			}
			hasDebug := res.headers.Get("x-debug") != ""
			if hasDebug != (tc.uploads == 1) {
				t.Errorf("x-debug present = %v", hasDebug)
			}
			client.Flush()
			entries := in.entries()
			if len(entries) != tc.uploads {
				t.Fatalf("uploaded %d entries, want %d", len(entries), tc.uploads)
			}
			if tc.uploads == 1 {
				content := harOf(entries[0])["response"].(map[string]any)["content"].(map[string]any)
				if text, ok := content["text"]; ok && text != "" {
					t.Errorf("oversized body was recorded (%d bytes)", len(text.(string)))
				}
			}
		})
	}
}

// HAR-013 (RES-21): behind a TLS-terminating proxy the connection is plain
// HTTP, so the logged scheme comes from the forwarding headers.
func TestLoggedSchemeBehindProxy(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{"x-forwarded-proto https", map[string]string{"X-Forwarded-Proto": "https"}, "https"},
		{"x-forwarded-proto chain uses the first hop", map[string]string{"X-Forwarded-Proto": "https, http"}, "https"},
		{"forwarded proto", map[string]string{"Forwarded": `for=192.0.2.60;proto="https"`}, "https"},
		{"invalid x-forwarded-proto falls back", map[string]string{"X-Forwarded-Proto": "wss"}, "http"},
		{"plain request", nil, "http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, drain := newTestClient(t, `{}`)
			client.Setup(func(r *restless.RequestInfo) restless.SetupResult { return restless.SetupResult{} })
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) })
			srv := httptest.NewServer(client.Middleware()(mux))
			defer srv.Close()

			req, _ := http.NewRequest("GET", srv.URL+"/v1/ping?x=1", nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()

			client.Flush()
			entries := drain()
			if len(entries) != 1 {
				t.Fatalf("expected 1 upload, got %d", len(entries))
			}
			har := entries[0]["request"].(map[string]any)["log"].(map[string]any)["entries"].([]any)[0].(map[string]any)
			got := har["request"].(map[string]any)["url"].(string)
			want := tc.want + "://" + strings.TrimPrefix(srv.URL, "http://") + "/v1/ping?x=1"
			if got != want {
				t.Errorf("logged URL = %q, want %q", got, want)
			}
		})
	}
}
