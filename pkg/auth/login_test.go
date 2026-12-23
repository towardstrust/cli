package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/towardstrust/cli/pkg/client"
)

func TestRunBrowserLogin_LoopbackPKCEEndToEnd(t *testing.T) {
	probeLn, pErr := net.Listen("tcp", "127.0.0.1:0")
	if pErr != nil {
		t.Skipf("skipping loopback socket test: %v", pErr)
	}
	probeConn, dErr := net.DialTimeout("tcp", probeLn.Addr().String(), 500*time.Millisecond)
	_ = probeLn.Close()
	if dErr != nil {
		t.Skipf("skipping loopback socket test in restricted sandbox: %v", dErr)
	}
	_ = probeConn.Close()

	var capturedChallenge string
	var capturedRedirectURI string

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/cli/oauth/token":
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			if vals.Get("grant_type") != "authorization_code" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			verifier := vals.Get("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if gotChallenge != capturedChallenge || vals.Get("redirect_uri") != capturedRedirectURI {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"PKCE mismatch"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "pkce_id_tok_123",
				"refresh_token": "tt_cli_rt_pkce_456",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"user_id":       "uid_user_loopback",
				"email":         "dev@example.com",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	var outBuf bytes.Buffer
	prof, err := RunBrowserLogin(context.Background(), BrowserLoginOptions{
		APIURL:     apiSrv.URL,
		ClientName: "tt CLI (test-host)",
		Timeout:    5 * time.Second,
		APIClient:  client.New(client.Options{APIURLOverride: apiSrv.URL}),
		Out:        &outBuf,
		OpenBrowser: func(authorizeURL string) error {
			parsed, err := url.Parse(authorizeURL)
			if err != nil {
				return err
			}
			if parsed.Path != "/v1/auth/cli/oauth/authorize" {
				t.Errorf("expected authorize path /v1/auth/cli/oauth/authorize, got %q", parsed.Path)
			}
			q := parsed.Query()
			capturedChallenge = q.Get("code_challenge")
			capturedRedirectURI = q.Get("redirect_uri")
			state := q.Get("state")

			go func() {
				cbURL := capturedRedirectURI + "?code=tt_ucli_code_loopback&state=" + url.QueryEscape(state)
				resp, err := http.Get(cbURL)
				if err != nil {
					t.Errorf("callback http.Get(%q) failed: %v", cbURL, err)
					return
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("RunBrowserLogin: %v", err)
	}
	if prof.AccessToken != "pkce_id_tok_123" || prof.RefreshToken != "tt_cli_rt_pkce_456" {
		t.Fatalf("unexpected profile tokens: %+v", prof)
	}
	if prof.Email != "dev@example.com" || !strings.Contains(outBuf.String(), "tt CLI (test-host)") {
		t.Fatalf("unexpected profile or output: %+v / %q", prof, outBuf.String())
	}
}

func TestLoopbackCallbackMux_HardeningAndAntiDoS(t *testing.T) {
	const expectedState = "0123456789abcdef0123456789abcdef"
	resultCh := make(chan callbackPayload, 1)
	mux := newLoopbackCallbackMux(expectedState, resultCh)

	assertSecurityHeaders := func(t *testing.T, h http.Header) {
		t.Helper()
		if got := h.Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("expected X-Frame-Options: DENY, got %q", got)
		}
		if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("expected X-Content-Type-Options: nosniff, got %q", got)
		}
		if got := h.Get("Content-Security-Policy"); got != "default-src 'none'; style-src 'unsafe-inline'" {
			t.Fatalf("unexpected Content-Security-Policy: %q", got)
		}
	}

	postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:12345/callback?code=abc&state="+expectedState, nil)
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /callback, got %d", postRec.Code)
	}
	assertSecurityHeaders(t, postRec.Header())
	if len(resultCh) != 0 {
		t.Fatalf("POST /callback must not push to resultCh")
	}

	probeReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/callback?code=probe&state=wrong_state", nil)
	probeRec := httptest.NewRecorder()
	mux.ServeHTTP(probeRec, probeReq)
	if probeRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched state, got %d", probeRec.Code)
	}
	assertSecurityHeaders(t, probeRec.Header())
	if len(resultCh) != 0 {
		t.Fatalf("mismatched state probe must not consume resultCh")
	}

	okReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/callback?code=tt_ucli_code_ok&state="+expectedState, nil)
	okRec := httptest.NewRecorder()
	mux.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid callback, got %d", okRec.Code)
	}
	assertSecurityHeaders(t, okRec.Header())
	select {
	case got := <-resultCh:
		if got.code != "tt_ucli_code_ok" || got.state != expectedState {
			t.Fatalf("unexpected callback payload: %+v", got)
		}
	default:
		t.Fatalf("expected valid callback to push resultCh")
	}
}

func TestOpenSystemBrowser_RejectsNonHTTPSchemes(t *testing.T) {
	badURLs := []string{
		"",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"-aCalculator",
		"ftp://example.com/auth",
		"http://",
		"https://api.towardstrust.io/v1/auth\nmalicious",
		"https://api.towardstrust.io/v1/auth evil",
	}
	for _, raw := range badURLs {
		if err := OpenSystemBrowser(raw); err == nil {
			t.Fatalf("expected OpenSystemBrowser(%q) to fail scheme/host validation", raw)
		}
	}
	if clean, err := validateBrowserURL("https://api.towardstrust.io/v1/auth/cli/oauth/authorize?state=123"); err != nil || clean == "" {
		t.Fatalf("expected https browser URL to pass validation, got err=%v", err)
	}
	if _, err := RunBrowserLogin(context.Background(), BrowserLoginOptions{
		APIURL:     "https://api.towardstrust.io",
		SiteOrigin: "http://towardstrust.io",
		NoBrowser:  true,
	}); err == nil || !strings.Contains(err.Error(), "invalid site origin") {
		t.Fatalf("expected non-loopback http:// SiteOrigin to be rejected, got %v", err)
	}
}
