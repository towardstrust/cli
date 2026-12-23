package auth

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/towardstrust/cli/pkg/client"
	"github.com/towardstrust/cli/pkg/config"
	"github.com/towardstrust/cli/pkg/render"
)

const (
	OAuthAuthorizePath = "/v1/auth/cli/oauth/authorize"
)

func GeneratePKCE() (verifier string, challenge string, err error) {
	buf := make([]byte, 48)
	if _, err := cryptorand.Read(buf); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func GenerateState() (string, error) {
	buf := make([]byte, 16)
	if _, err := cryptorand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func DefaultClientName() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		return "tt CLI"
	}
	clean := strings.TrimSpace(host)
	if idx := strings.IndexByte(clean, '.'); idx > 0 {
		clean = clean[:idx]
	}
	if len(clean) > 36 {
		clean = clean[:36]
	}
	return fmt.Sprintf("tt CLI (%s)", clean)
}

type BrowserLoginOptions struct {
	APIURL      string
	SiteOrigin  string
	ClientName  string
	NoBrowser   bool
	Timeout     time.Duration
	OpenBrowser func(targetURL string) error
	APIClient   *client.Client
	Out         io.Writer
}

type callbackPayload struct {
	code      string
	state     string
	errCode   string
	errDetail string
}

func RunBrowserLogin(ctx context.Context, opts BrowserLoginOptions) (config.Profile, error) {
	apiURL, err := config.ValidateBaseURL(opts.APIURL)
	if err != nil {
		return config.Profile{}, err
	}
	var siteOrigin string
	if strings.TrimSpace(opts.SiteOrigin) != "" {
		var sErr error
		siteOrigin, sErr = config.ValidateBaseURL(opts.SiteOrigin)
		if sErr != nil {
			return config.Profile{}, fmt.Errorf("invalid site origin: %w", sErr)
		}
	}
	clientName := render.Sanitize(strings.TrimSpace(opts.ClientName))
	if clientName == "" {
		clientName = render.Sanitize(DefaultClientName())
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	out := opts.Out
	if out == nil {
		out = os.Stderr
	}

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		return config.Profile{}, fmt.Errorf("generate PKCE verifier: %w", err)
	}
	expectedState, err := GenerateState()
	if err != nil {
		return config.Profile{}, fmt.Errorf("generate OAuth state: %w", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return config.Profile{}, fmt.Errorf("bind local loopback callback port: %w", err)
	}
	defer ln.Close()

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.Port <= 0 {
		return config.Profile{}, errors.New("unable to resolve bound loopback TCP port")
	}
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", tcpAddr.Port)

	resultCh := make(chan callbackPayload, 1)
	mux := newLoopbackCallbackMux(expectedState, resultCh)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	authQuery := url.Values{}
	authQuery.Set("response_type", "code")
	authQuery.Set("redirect_uri", redirectURI)
	authQuery.Set("code_challenge", challenge)
	authQuery.Set("code_challenge_method", "S256")
	authQuery.Set("state", expectedState)
	authQuery.Set("client_name", clientName)
	if siteOrigin != "" {
		authQuery.Set("site_origin", siteOrigin)
	}
	authorizeURL := apiURL + OAuthAuthorizePath + "?" + authQuery.Encode()

	fmt.Fprintf(out, "Opening browser to authorize %s...\n", clientName)
	fmt.Fprintf(out, "If your browser does not open automatically, visit:\n  %s\n\n", authorizeURL)
	if !opts.NoBrowser {
		opener := opts.OpenBrowser
		if opener == nil {
			opener = OpenSystemBrowser
		}
		if openErr := opener(authorizeURL); openErr != nil {
			fmt.Fprintf(out, "Note: could not launch browser automatically (%v). Open the URL above manually.\n", openErr)
		}
	}
	fmt.Fprintln(out, "Waiting for authorization in browser...")

	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cb callbackPayload
	select {
	case <-waitCtx.Done():
		return config.Profile{}, fmt.Errorf("timed out waiting for browser authorization (%s)", timeout)
	case cb = <-resultCh:
	}

	if cb.errCode != "" {
		safeCode := render.Truncate(cb.errCode, 80)
		if cb.errDetail != "" {
			return config.Profile{}, fmt.Errorf("authorization rejected (%s): %s", safeCode, render.Truncate(cb.errDetail, 240))
		}
		return config.Profile{}, fmt.Errorf("authorization rejected: %s", safeCode)
	}
	if !constantTimeStateEqual(cb.state, expectedState) {
		return config.Profile{}, errors.New("OAuth state mismatch in callback")
	}
	if cb.code == "" {
		return config.Profile{}, errors.New("missing authorization code in callback")
	}

	apiCli := opts.APIClient
	if apiCli == nil {
		apiCli = client.New(client.Options{APIURLOverride: apiURL})
	}
	exchanged, err := apiCli.ExchangeAuthCode(ctx, apiURL, cb.code, verifier, redirectURI)
	if err != nil {
		return config.Profile{}, err
	}

	expSec := exchanged.ExpiresIn
	if expSec <= 0 {
		expSec = 3600
	}
	return config.Profile{
		APIURL:       apiURL,
		SiteOrigin:   siteOrigin,
		AccessToken:  exchanged.AccessToken,
		RefreshToken: exchanged.RefreshToken,
		ExpiresAt:    time.Now().UTC().Add(time.Duration(expSec) * time.Second),
		UserID:       exchanged.UserID,
		Email:        exchanged.Email,
		UpdatedAt:    time.Now().UTC(),
	}, nil
}

func newLoopbackCallbackMux(expectedState string, resultCh chan<- callbackPayload) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		w.Header().Set("Referrer-Policy", "no-referrer")

		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = io.WriteString(w, buildCallbackHTML(false, "Method not allowed."))
			return
		}

		q := r.URL.Query()
		res := callbackPayload{
			code:      strings.TrimSpace(q.Get("code")),
			state:     strings.TrimSpace(q.Get("state")),
			errCode:   strings.TrimSpace(q.Get("error")),
			errDetail: strings.TrimSpace(q.Get("error_description")),
		}

		if expectedState == "" || !constantTimeStateEqual(res.state, expectedState) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, buildCallbackHTML(false, "State mismatch while completing CLI authorization."))
			return
		}

		if res.errCode != "" || res.code == "" {
			msg := res.errDetail
			if msg == "" {
				msg = "Authorization was cancelled or incomplete."
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, buildCallbackHTML(false, msg))
		} else {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, buildCallbackHTML(true, "Your terminal is now authenticated with TowardsTrust. You may close this browser tab."))
		}

		select {
		case resultCh <- res:
		default:
		}
	})
	return mux
}

func constantTimeStateEqual(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func validateBrowserURL(targetURL string) (string, error) {
	trimmed := strings.TrimSpace(targetURL)
	if strings.IndexFunc(trimmed, func(r rune) bool { return r <= 0x20 || r == 0x7f }) >= 0 {
		return "", fmt.Errorf("refusing to open browser URL containing control or whitespace characters")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", fmt.Errorf("refusing to open non-HTTP(S) browser URL %q", targetURL)
	}
	return parsed.String(), nil
}

func OpenSystemBrowser(targetURL string) error {
	cleanURL, err := validateBrowserURL(targetURL)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", cleanURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", cleanURL)
	default:
		cmd = exec.Command("xdg-open", cleanURL)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

func buildCallbackHTML(ok bool, message string) string {
	title := "CLI Authorized — TowardsTrust"
	pill := "Authorized"
	pillBg := "#e6f5f1"
	pillFg := "#0e5a4f"
	heading := "tt CLI Connected"
	if !ok {
		title = "CLI Authorization Failed — TowardsTrust"
		pill = "Authorization incomplete"
		pillBg = "#fdecec"
		pillFg = "#9b1c1c"
		heading = "Unable to Authorize tt CLI"
	}
	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>%s</title>
<style>
  body { margin: 0; min-height: 100dvh; display: grid; place-items: center; background: #f4f7f6; color: #19211e; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; padding: 24px; box-sizing: border-box; }
  main { max-width: 460px; width: 100%%; background: #ffffff; border: 1px solid #d7e3df; border-radius: 16px; padding: 28px; box-shadow: 0 8px 28px rgba(17, 35, 30, 0.06); }
  .pill { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: %s; color: %s; margin-bottom: 14px; }
  h1 { margin: 0 0 10px; font-size: 22px; letter-spacing: -0.02em; }
  p { margin: 0; font-size: 14.5px; line-height: 1.55; color: #4b5a55; }
</style>
</head>
<body>
  <main>
    <span class="pill">%s</span>
    <h1>%s</h1>
    <p>%s</p>
  </main>
</body>
</html>`,
		html.EscapeString(title),
		pillBg,
		pillFg,
		html.EscapeString(pill),
		html.EscapeString(heading),
		html.EscapeString(message),
	)
}
