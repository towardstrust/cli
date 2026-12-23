package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/towardstrust/cli/pkg/client"
	"github.com/towardstrust/cli/pkg/config"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newMockPublicMux(t *testing.T) (*http.ServeMux, *int) {
	t.Helper()
	mux := http.NewServeMux()
	refreshCalls := new(int)

	requireBearer := func(w http.ResponseWriter, r *http.Request) bool {
		auth := r.Header.Get("Authorization")
		if auth == "Bearer expired_tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"code":"unauthorized","error":"Token expired"}`)
			return false
		}
		if auth != "Bearer fresh_tok" && auth != "Bearer static_ci_tok" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"code":"unauthorized","error":"Unauthorized"}`)
			return false
		}
		return true
	}

	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"region": "europe-west4",
			"regions": map[string]any{
				"europe-west4": map[string]any{
					"status": "green",
					"city":   "Eemshaven",
					"services": map[string]any{
						"token": map[string]any{"instances": 2, "status": "green"},
					},
				},
			},
		})
	})

	mux.HandleFunc("/v1/auth/cli/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(raw))
		if vals.Get("grant_type") == "refresh_token" && vals.Get("refresh_token") == "tt_cli_rt_valid" {
			*refreshCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "fresh_tok",
				"refresh_token": "tt_cli_rt_rotated",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"user_id":       "uid_owner_1",
				"email":         "owner@acme.example",
			})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	})

	mux.HandleFunc("/v1/auth/cli/whoami", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"userId":      "uid_owner_1",
			"email":       "owner@acme.example",
			"role":        "user",
			"isAdmin":     false,
			"authMethod":  "jwt",
			"environment": "prod",
			"organizations": []map[string]any{
				{
					"id":           42,
					"name":         "Acme Corp",
					"subscription": "pro",
					"roles":        []string{"owner", "finance", "viewer"},
					"isOwner":      true,
					"isFinance":    true,
					"isViewer":     true,
					"domainCount":  1,
				},
			},
		})
	})

	mux.HandleFunc("/v1/customers", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"customers": []map[string]any{
				{
					"id":                 42,
					"name":               "Acme Corp",
					"subscription":       "pro",
					"subscriptionStatus": "active",
					"maxDomains":         3,
					"domains": []map[string]any{
						{"id": 101, "customerId": 42, "domain": "token.acme.example", "verified": true, "config": map[string]any{"host": "token.acme.example", "compliance": "eu"}},
					},
					"users": []map[string]any{
						{"userId": "uid_owner_1", "email": "owner@acme.example", "isOwner": true, "isFinance": true, "isViewer": true},
					},
				},
			},
		})
	})

	mux.HandleFunc("/v1/customers/42", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"customer": map[string]any{
				"id":                   42,
				"name":                 "Acme Corp",
				"subscription":         "pro",
				"subscriptionStatus":   "active",
				"billingInterval":      "monthly",
				"billingCurrency":      "EUR",
				"paymentMethodSummary": "Visa •••• 4242",
				"maxDomains":           3,
				"securityCveEnabled":   true,
				"domains": []map[string]any{
					{"id": 101, "customerId": 42, "domain": "token.acme.example", "verified": true, "config": map[string]any{"host": "token.acme.example", "compliance": "eu"}},
				},
				"users": []map[string]any{
					{"userId": "uid_owner_1", "email": "owner@acme.example", "isOwner": true, "isFinance": true, "isViewer": true},
				},
			},
			"usage": map[string]any{
				"customerId":     42,
				"period":         "2026-12",
				"subscription":   "pro",
				"quota":          250000,
				"extraCredits":   50000,
				"effectiveQuota": 300000,
				"remainingQuota": 210000,
			},
			"invoices": []map[string]any{
				{
					"id":            9001,
					"invoiceNumber": "TT-2026-0091",
					"description":   "TowardsTrust Pro (Monthly)",
					"currency":      "EUR",
					"amountCents":   9900,
					"taxCents":      2079,
					"status":        "paid",
					"createdAt":     "2026-12-01T09:00:00Z",
				},
			},
		})
	})

	mux.HandleFunc("/v1/customers/42/usage", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"usage": map[string]any{
				"customerId":           42,
				"period":               "2026-12",
				"subscription":         "pro",
				"quota":                250000,
				"extraCredits":         50000,
				"effectiveQuota":       300000,
				"identityRequests":     60000,
				"preventQuotaRequests": 20000,
				"assessmentRequests":   10000,
				"remainingQuota":       210000,
			},
		})
	})

	mux.HandleFunc("/v1/customers/42/invoices", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"invoices": []map[string]any{
				{
					"id":            9001,
					"invoiceNumber": "TT-2026-0091",
					"description":   "TowardsTrust Pro (Monthly)",
					"currency":      "EUR",
					"amountCents":   9900,
					"status":        "paid",
					"createdAt":     "2026-12-01T09:00:00Z",
				},
			},
		})
	})

	mux.HandleFunc("/v1/customers/42/tokens", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"secret": "tt_live_secret_xyz123",
				"token": map[string]any{
					"id":          55,
					"customerId":  42,
					"tokenPrefix": "tt_live_secr",
					"label":       "CI Pipeline",
					"createdAt":   "2026-12-22T12:00:00Z",
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tokens": []map[string]any{
				{
					"id":             55,
					"customerId":     42,
					"tokenPrefix":    "tt_live_secr",
					"label":          "CI Pipeline",
					"createdByEmail": "owner@acme.example",
					"createdAt":      "2026-12-22T12:00:00Z",
				},
			},
		})
	})

	mux.HandleFunc("/v1/customers/42/overview", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"customerId":    42,
			"window":        "7d",
			"fromDay":       "2026-12-16",
			"toDay":         "2026-12-22",
			"totalRequests": 14200,
			"trafficTypes": map[string]any{
				"total": 14200, "human": 10000, "agentic": 800, "bot": 3000, "automation": 200, "fraud": 150, "exploit": 50, "direct": 13500, "proxy": 700,
			},
			"staticVsDynamic": map[string]any{
				"totalPrevent": 14000, "totalIdentity": 13000, "matched": 12800, "matchRatePct": 98.5,
			},
		})
	})

	mux.HandleFunc("/v1/customers/42/health", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"customerId":    42,
			"region":        "europe-west4",
			"domainCatalog": []string{"token.acme.example"},
			"throughput": map[string]any{
				"total": map[string]any{"1s": 4, "5s": 19, "1m": 210, "15m": 3100, "60m": 12400},
			},
		})
	})

	mux.HandleFunc("/v1/domains", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"domains": []map[string]any{
				{
					"id":         101,
					"customerId": 42,
					"domain":     "token.acme.example",
					"verified":   true,
					"config": map[string]any{
						"host":       "token.acme.example",
						"compliance": "eu",
					},
				},
			},
		})
	})

	mux.HandleFunc("/v1/domains/token.acme.example/identities", func(w http.ResponseWriter, r *http.Request) {
		if !requireBearer(w, r) {
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"domain":       "token.acme.example",
			"day":          "2026-12-22",
			"subscription": "pro",
			"count":        1,
			"items": []map[string]any{
				{
					"id":            777001,
					"ts":            time.Now().UTC().UnixMilli(),
					"domain":        "token.acme.example",
					"correlationId": "corr_abc123",
					"data": map[string]any{
						"traffic": "human",
						"conn":    map[string]any{"ip": "203.0.113.10", "country": "NL"},
						"dev":     map[string]any{"browser": "Chrome", "os": "macOS"},
						"risk":    map[string]any{"score": 12, "confidence": 95},
					},
				},
			},
		})
	})

	return mux, refreshCalls
}

func TestPublicCLI_SecurityHardening_RedirectsSanitizationAndRefreshLogin(t *testing.T) {
	mux, refreshCalls := newMockPublicMux(t)
	mux.HandleFunc("/v1/domains/evil.example/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"code":"bad_domain\u001b]52;c;cHdu\u0007","error":"Invalid host \u001b[2J\u001b]0;spoof\u0007evil.example"}`)
	})

	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "evil.attacker.example" {
			t.Fatalf("HTTP client followed cross-origin redirect to %s (Authorization=%q)", r.URL.String(), r.Header.Get("Authorization"))
		}
		if r.URL.Path == "/v1/redirect-cross-origin" {
			hdr := make(http.Header)
			hdr.Set("Location", "https://evil.attacker.example/collect")
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     hdr,
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		}
		rec := &responseBuffer{header: make(http.Header)}
		mux.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		return &http.Response{
			StatusCode: rec.status,
			Header:     rec.header,
			Body:       io.NopCloser(bytes.NewReader(rec.body.Bytes())),
			Request:    r,
		}, nil
	})

	// 1. `tt login --token-stdin` with a `tt_cli_rt_...` refresh token caches AccessToken + rotated RefreshToken
	// so subsequent commands do NOT hit /v1/auth/cli/oauth/token on every invocation.
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	httpCli := &http.Client{Transport: transport}

	var loginOut, loginErr bytes.Buffer
	code := Run(context.Background(), []string{"login", "--token-stdin"}, RuntimeDeps{
		In:         strings.NewReader("tt_cli_rt_valid\n"),
		Out:        &loginOut,
		ErrOut:     &loginErr,
		HTTPClient: httpCli,
		ConfigPath: cfgPath,
	})
	if code != 0 || *refreshCalls != 1 {
		t.Fatalf("expected login --token-stdin with tt_cli_rt_ to exchange once (code=%d, refreshes=%d): err=%q", code, *refreshCalls, loginErr.String())
	}
	savedStore, err := config.LoadFromPath(cfgPath)
	if err != nil {
		t.Fatalf("LoadFromPath: %v", err)
	}
	prof, ok := savedStore.GetProfile("default")
	if !ok || prof.StaticToken != "" || prof.AccessToken != "fresh_tok" || prof.RefreshToken != "tt_cli_rt_rotated" {
		t.Fatalf("expected cached access token + rotated refresh token without staticToken, got %+v", prof)
	}

	// Subsequent command reuses cached 1h AccessToken with 0 extra /oauth/token calls
	var whoOut, whoErr bytes.Buffer
	code = Run(context.Background(), []string{"whoami"}, RuntimeDeps{
		Out:        &whoOut,
		ErrOut:     &whoErr,
		HTTPClient: httpCli,
		ConfigPath: cfgPath,
	})
	if code != 0 || *refreshCalls != 1 {
		t.Fatalf("expected 0 extra token refreshes on subsequent command, got code=%d refreshes=%d err=%q", code, *refreshCalls, whoErr.String())
	}

	// 3. JSON API error containing OSC-52 / CSI sequences is sanitized on stderr
	apiCli := client.New(client.Options{
		Store:      savedStore,
		HTTPClient: httpCli,
	})
	var dummy map[string]any
	apiErr := apiCli.GetJSON(context.Background(), "/v1/domains/evil.example/health", nil, &dummy)
	if apiErr == nil {
		t.Fatalf("expected error from /v1/domains/evil.example/health")
	}
	if strings.ContainsAny(apiErr.Error(), "\x1b\x07") || strings.Contains(apiErr.Error(), "cHdu") {
		t.Fatalf("APIError.Error() leaked terminal escape sequence: %q", apiErr.Error())
	}
}

func TestPublicCLI_EndToEndCommandsAutoRefreshAndNoAdminCommand(t *testing.T) {
	mux, refreshCalls := newMockPublicMux(t)
	httpCli := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := &responseBuffer{header: make(http.Header)}
			mux.ServeHTTP(rec, r)
			if rec.status == 0 {
				rec.status = http.StatusOK
			}
			return &http.Response{
				StatusCode: rec.status,
				Header:     rec.header,
				Body:       io.NopCloser(bytes.NewReader(rec.body.Bytes())),
				Request:    r,
			}, nil
		}),
	}

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	st, err := config.LoadFromPath(cfgPath)
	if err != nil {
		t.Fatalf("LoadFromPath: %v", err)
	}
	st.SetProfile("default", config.Profile{
		APIURL:       "https://api.towardstrust.io",
		AccessToken:  "expired_tok",
		RefreshToken: "tt_cli_rt_valid",
		ExpiresAt:    time.Now().UTC().Add(30 * time.Minute),
	}, true)
	if err := st.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	execCLI := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := Run(context.Background(), args, RuntimeDeps{
			Out:        &out,
			ErrOut:     &errOut,
			HTTPClient: httpCli,
			ConfigPath: cfgPath,
		})
		return code, out.String(), errOut.String()
	}

	// 1. Public build must NOT expose 'tt admin'
	code, _, errOut := execCLI("admin", "health")
	if code != 2 || !strings.Contains(errOut, `unknown command "admin"`) {
		t.Fatalf("expected unknown command 'admin' in public CLI, got code=%d err=%q", code, errOut)
	}

	// 2. Public status requires no auth
	code, out, errOut := execCLI("status")
	if code != 0 || !strings.Contains(out, "europe-west4") || !strings.Contains(out, "Eemshaven") {
		t.Fatalf("status failed (code=%d): out=%q err=%q", code, out, errOut)
	}

	// 3. whoami triggers automatic 401 token refresh against /v1/auth/cli/oauth/token and lists organizations
	code, out, errOut = execCLI("whoami")
	if code != 0 || *refreshCalls != 1 || !strings.Contains(out, "owner@acme.example") || !strings.Contains(out, "Acme Corp") {
		t.Fatalf("whoami failed (code=%d, refreshes=%d): out=%q err=%q", code, *refreshCalls, out, errOut)
	}

	// 4. orgs, domains, overview, health, requests, usage, billing, tokens all resolve org #42 automatically
	for _, tc := range []struct {
		args   []string
		expect string
	}{
		{[]string{"orgs"}, "Acme Corp"},
		{[]string{"orgs", "get"}, "Organization #42"},
		{[]string{"domains"}, "token.acme.example"},
		{[]string{"overview"}, "14,200"},
		{[]string{"overview"}, "800 agentic"},
		{[]string{"overview"}, "200 automation"},
		{[]string{"health"}, "12,400"},
		{[]string{"requests", "token.acme.example"}, "corr_abc123"},
		{[]string{"usage"}, "300,000"},
		{[]string{"billing"}, "TT-2026-0091"},
		{[]string{"billing"}, "€99.00"},
		{[]string{"billing", "invoices"}, "TT-2026-0091"},
		{[]string{"tokens"}, "CI Pipeline"},
		{[]string{"tokens", "create", "CI Pipeline"}, "tt_live_secret_xyz123"},
	} {
		c, o, e := execCLI(tc.args...)
		if c != 0 || !strings.Contains(o, tc.expect) {
			t.Fatalf("command %v failed (code=%d, want %q): out=%q err=%q", tc.args, c, tc.expect, o, e)
		}
	}
}

type responseBuffer struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (r *responseBuffer) Header() http.Header { return r.header }
func (r *responseBuffer) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(b)
}
func (r *responseBuffer) WriteHeader(statusCode int) { r.status = statusCode }
