package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/towardstrust/cli/pkg/config"
	"github.com/towardstrust/cli/pkg/render"
)

const (
	OAuthTokenPath = "/v1/auth/cli/oauth/token"
)

type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Params     map[string]any
	RawBody    string
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	msg := render.Sanitize(strings.TrimSpace(e.Message))
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	code := render.Sanitize(strings.TrimSpace(e.Code))
	if code != "" && code != "bad_request" && code != "unauthorized" && code != "forbidden" && code != "not_found" {
		return fmt.Sprintf("HTTP %d (%s): %s", e.StatusCode, code, msg)
	}
	return fmt.Sprintf("HTTP %d: %s", e.StatusCode, msg)
}

type TokenExchangeResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	UserID       string `json:"user_id"`
	Email        string `json:"email"`
}

type Options struct {
	Store                *config.Store
	ProfileName          string
	APIURLOverride       string
	TokenOverride        string
	FallbackTokenEnvVars []string
	HTTPClient           *http.Client
	In                   io.Reader
	ErrOut               io.Writer
	NonInteractive       bool
	UserAgent            string
}

type Client struct {
	mu                   sync.Mutex
	store                *config.Store
	profileName          string
	apiURLOverride       string
	tokenOverride        string
	fallbackTokenEnvVars []string
	httpClient           *http.Client
	in                   io.Reader
	errOut               io.Writer
	nonInteractive       bool
	userAgent            string

	// Ephemeral in-memory cache when a `tt_cli_rt_...` refresh token is supplied via --token / $TT_TOKEN
	ephemeralAccessToken string
	ephemeralRefreshTok  string
	ephemeralExpiresAt   time.Time
}

func defaultHTTPClient() *http.Client {
	var transport http.RoundTripper
	if certFile := strings.TrimSpace(os.Getenv("SSL_CERT_FILE")); certFile != "" {
		if pemBytes, err := os.ReadFile(certFile); err == nil && len(pemBytes) > 0 {
			pool, poolErr := x509.SystemCertPool()
			if poolErr != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pemBytes) {
				if base, ok := http.DefaultTransport.(*http.Transport); ok {
					cloned := base.Clone()
					if cloned.TLSClientConfig == nil {
						cloned.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
					} else {
						cloned.TLSClientConfig = cloned.TLSClientConfig.Clone()
					}
					cloned.TLSClientConfig.RootCAs = pool
					transport = cloned
				}
			}
		}
	}
	return &http.Client{
		Timeout:   45 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 HTTP redirects")
			}
			if len(via) > 0 {
				orig := via[0].URL
				if !strings.EqualFold(req.URL.Scheme, orig.Scheme) || !strings.EqualFold(req.URL.Host, orig.Host) {
					return fmt.Errorf("refusing cross-origin HTTP redirect from %s://%s to %s://%s", orig.Scheme, orig.Host, req.URL.Scheme, req.URL.Host)
				}
			}
			return nil
		},
	}
}

func New(opts Options) *Client {
	hc := opts.HTTPClient
	if hc == nil {
		hc = defaultHTTPClient()
	}
	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	errOut := opts.ErrOut
	if errOut == nil {
		errOut = os.Stderr
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = fmt.Sprintf("tt-cli/1.0 (%s/%s)", runtime.GOOS, runtime.GOARCH)
	}
	profName := strings.TrimSpace(opts.ProfileName)
	if opts.Store != nil {
		profName = opts.Store.EffectiveProfileName(profName)
	} else if profName == "" {
		profName = config.DefaultProfileName
	}
	return &Client{
		store:                opts.Store,
		profileName:          profName,
		apiURLOverride:       strings.TrimSpace(opts.APIURLOverride),
		tokenOverride:        strings.TrimSpace(opts.TokenOverride),
		fallbackTokenEnvVars: append([]string(nil), opts.FallbackTokenEnvVars...),
		httpClient:           hc,
		in:                   in,
		errOut:               errOut,
		nonInteractive:       opts.NonInteractive,
		userAgent:            ua,
	}
}

func (c *Client) ResolveBaseURL() (string, error) {
	if c.apiURLOverride != "" {
		return config.ValidateBaseURL(c.apiURLOverride)
	}
	if envRaw := strings.TrimSpace(os.Getenv("TT_API_URL")); envRaw != "" {
		return config.ValidateBaseURL(envRaw)
	}
	if c.store != nil {
		c.mu.Lock()
		prof, ok := c.store.GetProfile(c.profileName)
		c.mu.Unlock()
		if ok {
			return config.ValidateBaseURL(prof.NormalizedAPIURL())
		}
	}
	return config.DefaultAPIURL, nil
}

func (c *Client) BaseURL() string {
	if u, err := c.ResolveBaseURL(); err == nil {
		return u
	}
	if c.apiURLOverride != "" {
		return config.NormalizeBaseURL(c.apiURLOverride)
	}
	if envURL := config.NormalizeBaseURL(os.Getenv("TT_API_URL")); envURL != "" {
		return envURL
	}
	if c.store != nil {
		c.mu.Lock()
		prof, ok := c.store.GetProfile(c.profileName)
		c.mu.Unlock()
		if ok {
			return prof.NormalizedAPIURL()
		}
	}
	return config.DefaultAPIURL
}

func (c *Client) ProfileName() string {
	return c.profileName
}

func (c *Client) ResolveExplicitOrEnvToken() string {
	if c.tokenOverride != "" {
		return c.tokenOverride
	}
	if envTok := strings.TrimSpace(os.Getenv("TT_TOKEN")); envTok != "" {
		return envTok
	}
	for _, envKey := range c.fallbackTokenEnvVars {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			return v
		}
	}
	return ""
}

func (c *Client) exchangeEphemeralRefreshToken(ctx context.Context, baseURL, rawRefreshTok string, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := time.Now().UTC()
	if !force && c.ephemeralAccessToken != "" && now.Add(2*time.Minute).Before(c.ephemeralExpiresAt) {
		return c.ephemeralAccessToken, nil
	}
	rt := rawRefreshTok
	if c.ephemeralRefreshTok != "" {
		rt = c.ephemeralRefreshTok
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", rt)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+OAuthTokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("exchange CLI refresh token: %w", err)
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return "", parseHTTPFailure(resp.StatusCode, rawBody)
	}
	var out TokenExchangeResponse
	if err := json.Unmarshal(rawBody, &out); err != nil || strings.TrimSpace(out.AccessToken) == "" {
		return "", errors.New("invalid token refresh response from server")
	}
	expSec := out.ExpiresIn
	if expSec <= 0 {
		expSec = 3600
	}
	c.ephemeralAccessToken = strings.TrimSpace(out.AccessToken)
	if strings.TrimSpace(out.RefreshToken) != "" {
		c.ephemeralRefreshTok = strings.TrimSpace(out.RefreshToken)
	}
	c.ephemeralExpiresAt = now.Add(time.Duration(expSec) * time.Second)
	return c.ephemeralAccessToken, nil
}

func (c *Client) resolveBearerToken(ctx context.Context, forceRefresh bool) (token string, canRefresh bool, err error) {
	targetBaseURL, err := c.ResolveBaseURL()
	if err != nil {
		return "", false, err
	}
	if explicitTok := c.ResolveExplicitOrEnvToken(); explicitTok != "" {
		if strings.HasPrefix(explicitTok, "tt_cli_rt_") {
			exchanged, exErr := c.exchangeEphemeralRefreshToken(ctx, targetBaseURL, explicitTok, forceRefresh)
			if exErr != nil {
				return "", false, exErr
			}
			return exchanged, true, nil
		}
		return explicitTok, false, nil
	}
	if c.store == nil {
		return "", false, errors.New("not authenticated: run 'tt login' or pass --token / TT_TOKEN")
	}

	c.mu.Lock()
	prof, ok := c.store.GetProfile(c.profileName)
	c.mu.Unlock()
	if !ok || !prof.HasCredentials() {
		return "", false, fmt.Errorf("profile %q is not authenticated: run 'tt login'", c.profileName)
	}
	profBaseURL, pErr := config.ValidateBaseURL(prof.NormalizedAPIURL())
	if pErr != nil {
		return "", false, fmt.Errorf("profile %q has invalid API URL: %w", c.profileName, pErr)
	}
	if targetBaseURL != profBaseURL {
		return "", false, fmt.Errorf("refusing to send stored credentials for profile %q (%s) to %s; pass --token / TT_TOKEN or --profile matching %s", c.profileName, profBaseURL, targetBaseURL, targetBaseURL)
	}
	if tok := strings.TrimSpace(prof.StaticToken); tok != "" {
		if strings.HasPrefix(tok, "tt_cli_rt_") {
			exchanged, exErr := c.exchangeEphemeralRefreshToken(ctx, targetBaseURL, tok, forceRefresh)
			if exErr != nil {
				return "", false, exErr
			}
			return exchanged, true, nil
		}
		return tok, false, nil
	}

	hasRT := strings.TrimSpace(prof.RefreshToken) != ""
	if hasRT && (forceRefresh || prof.NeedsRefresh(time.Now().UTC())) {
		refreshed, rotatedOnServer, rErr := c.refreshProfileToken(ctx, forceRefresh)
		if rErr != nil {
			if !rotatedOnServer && !forceRefresh && strings.TrimSpace(prof.AccessToken) != "" && time.Now().UTC().Before(prof.ExpiresAt) {
				return strings.TrimSpace(prof.AccessToken), hasRT, nil
			}
			return "", false, rErr
		}
		return refreshed, true, nil
	}
	if tok := strings.TrimSpace(prof.AccessToken); tok != "" {
		return tok, hasRT, nil
	}
	return "", false, fmt.Errorf("profile %q has no active session token: run 'tt login'", c.profileName)
}

func (c *Client) refreshProfileToken(ctx context.Context, force bool) (token string, rotatedOnServer bool, err error) {
	targetBaseURL, err := c.ResolveBaseURL()
	if err != nil {
		return "", false, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.store == nil {
		return "", false, errors.New("no credential store configured")
	}
	prof, ok := c.store.GetProfile(c.profileName)
	if !ok || strings.TrimSpace(prof.RefreshToken) == "" {
		return "", false, errors.New("session expired and no refresh token is available; run 'tt login'")
	}
	profBaseURL, pErr := config.ValidateBaseURL(prof.NormalizedAPIURL())
	if pErr != nil {
		return "", false, fmt.Errorf("profile %q has invalid API URL: %w", c.profileName, pErr)
	}
	if targetBaseURL != profBaseURL {
		return "", false, fmt.Errorf("refusing to refresh stored credentials for profile %q (%s) against %s; pass --token / TT_TOKEN or --profile matching %s", c.profileName, profBaseURL, targetBaseURL, targetBaseURL)
	}

	now := time.Now().UTC()
	if !force && !prof.NeedsRefresh(now) && strings.TrimSpace(prof.AccessToken) != "" {
		return strings.TrimSpace(prof.AccessToken), false, nil
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", strings.TrimSpace(prof.RefreshToken))

	endpoint := profBaseURL + OAuthTokenPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("refresh CLI session: %w", err)
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return "", false, parseHTTPFailure(resp.StatusCode, rawBody)
	}

	var out TokenExchangeResponse
	if err := json.Unmarshal(rawBody, &out); err != nil || strings.TrimSpace(out.AccessToken) == "" {
		return "", false, errors.New("invalid token refresh response from server")
	}

	expSec := out.ExpiresIn
	if expSec <= 0 {
		expSec = 3600
	}
	prof.AccessToken = strings.TrimSpace(out.AccessToken)
	if strings.TrimSpace(out.RefreshToken) != "" {
		prof.RefreshToken = strings.TrimSpace(out.RefreshToken)
	}
	prof.ExpiresAt = time.Now().UTC().Add(time.Duration(expSec) * time.Second)
	if strings.TrimSpace(out.UserID) != "" {
		prof.UserID = strings.TrimSpace(out.UserID)
	}
	if strings.TrimSpace(out.Email) != "" {
		prof.Email = strings.TrimSpace(out.Email)
	}
	c.store.SetProfile(c.profileName, prof, false)
	if saveErr := c.store.Save(); saveErr != nil {
		fmt.Fprintf(c.errOut, "warning: failed to persist rotated session credentials to %s: %v\n", c.store.Path(), saveErr)
		return "", true, fmt.Errorf("persist rotated session credentials to %s: %w", c.store.Path(), saveErr)
	}
	return prof.AccessToken, true, nil
}

func (c *Client) ExchangeAuthCode(ctx context.Context, baseURL, code, codeVerifier, redirectURI string) (TokenExchangeResponse, error) {
	var cleanBase string
	var err error
	if strings.TrimSpace(baseURL) != "" {
		cleanBase, err = config.ValidateBaseURL(baseURL)
	} else {
		cleanBase, err = c.ResolveBaseURL()
	}
	if err != nil {
		return TokenExchangeResponse{}, err
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", strings.TrimSpace(code))
	form.Set("code_verifier", strings.TrimSpace(codeVerifier))
	form.Set("redirect_uri", strings.TrimSpace(redirectURI))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cleanBase+OAuthTokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenExchangeResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return TokenExchangeResponse{}, fmt.Errorf("exchange authorization code: %w", err)
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return TokenExchangeResponse{}, parseHTTPFailure(resp.StatusCode, rawBody)
	}

	var out TokenExchangeResponse
	if err := json.Unmarshal(rawBody, &out); err != nil || strings.TrimSpace(out.AccessToken) == "" {
		return TokenExchangeResponse{}, errors.New("invalid authorization code exchange payload")
	}
	return out, nil
}

func (c *Client) ExchangeRefreshToken(ctx context.Context, baseURL, refreshToken string) (TokenExchangeResponse, error) {
	var cleanBase string
	var err error
	if strings.TrimSpace(baseURL) != "" {
		cleanBase, err = config.ValidateBaseURL(baseURL)
	} else {
		cleanBase, err = c.ResolveBaseURL()
	}
	if err != nil {
		return TokenExchangeResponse{}, err
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", strings.TrimSpace(refreshToken))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cleanBase+OAuthTokenPath, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenExchangeResponse{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return TokenExchangeResponse{}, fmt.Errorf("exchange refresh token: %w", err)
	}
	defer resp.Body.Close()

	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode != http.StatusOK {
		return TokenExchangeResponse{}, parseHTTPFailure(resp.StatusCode, rawBody)
	}

	var out TokenExchangeResponse
	if err := json.Unmarshal(rawBody, &out); err != nil || strings.TrimSpace(out.AccessToken) == "" {
		return TokenExchangeResponse{}, errors.New("invalid token refresh response from server")
	}
	return out, nil
}

type RequestOptions struct {
	Method   string
	Path     string
	Query    url.Values
	Body     any
	NoAuth   bool
	MaxBytes int64
}

func (c *Client) DoBytes(ctx context.Context, opts RequestOptions) ([]byte, http.Header, error) {
	return c.doBytesInternal(ctx, opts, false, false)
}

func (c *Client) doBytesInternal(ctx context.Context, opts RequestOptions, retriedRefresh bool, retriedStepUp bool) ([]byte, http.Header, error) {
	baseURL, err := c.ResolveBaseURL()
	if err != nil {
		return nil, nil, err
	}
	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodGet
	}
	path := opts.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	fullURL := baseURL + path
	if len(opts.Query) > 0 {
		encoded := opts.Query.Encode()
		if encoded != "" {
			if strings.Contains(fullURL, "?") {
				fullURL += "&" + encoded
			} else {
				fullURL += "?" + encoded
			}
		}
	}

	var bodyBytes []byte
	if opts.Body != nil {
		encoded, err := json.Marshal(opts.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("encode request JSON: %w", err)
		}
		bodyBytes = encoded
	}

	var bearer string
	var canRefresh bool
	if !opts.NoAuth {
		var err error
		bearer, canRefresh, err = c.resolveBearerToken(ctx, false)
		if err != nil {
			return nil, nil, err
		}
	}

	var bodyReader io.Reader
	if bodyBytes != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if bodyBytes != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	maxRead := opts.MaxBytes
	if maxRead <= 0 {
		maxRead = 32 << 20
	}
	rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRead+1))
	if readErr != nil {
		return nil, resp.Header, fmt.Errorf("read %s %s response: %w", method, path, readErr)
	}
	if int64(len(rawResp)) > maxRead {
		return nil, resp.Header, fmt.Errorf("%s %s response exceeded maximum size limit (%s)", method, path, render.FormatBytes(maxRead))
	}

	if resp.StatusCode == http.StatusUnauthorized && !opts.NoAuth && canRefresh && !retriedRefresh {
		if _, _, rErr := c.resolveBearerToken(ctx, true); rErr == nil {
			return c.doBytesInternal(ctx, opts, true, retriedStepUp)
		}
	}

	if resp.StatusCode >= 400 {
		apiErr := parseHTTPFailure(resp.StatusCode, rawResp)
		var typedErr *APIError
		if errors.As(apiErr, &typedErr) &&
			typedErr.Code == "step_up_required" &&
			!opts.NoAuth &&
			!retriedStepUp &&
			!c.nonInteractive &&
			render.IsTerminalReader(c.in) {
			if sErr := c.performInteractiveStepUp(ctx, canRefresh); sErr == nil {
				return c.doBytesInternal(ctx, opts, retriedRefresh, true)
			}
		}
		return nil, resp.Header, apiErr
	}

	return rawResp, resp.Header, nil
}

func (c *Client) performInteractiveStepUp(ctx context.Context, canRefresh bool) error {
	fmt.Fprintln(c.errOut, "Step-up verification required (15-minute window). Sending 6-letter verification code to your email...")
	var sendResp struct {
		Status string `json:"status"`
	}
	if err := c.PostJSON(ctx, "/v1/auth/verify-email/send", nil, map[string]any{}, &sendResp); err != nil {
		return err
	}
	fmt.Fprint(c.errOut, "Enter 6-letter verification code: ")
	reader := bufio.NewReader(c.in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	code := strings.ToUpper(strings.TrimSpace(line))
	if code == "" {
		return errors.New("step-up verification cancelled")
	}

	var confirmResp struct {
		Status string `json:"status"`
	}
	if err := c.PostJSON(ctx, "/v1/auth/verify-email/confirm", nil, map[string]any{
		"code":   code,
		"stepUp": true,
	}, &confirmResp); err != nil {
		return err
	}
	if canRefresh {
		if _, _, rErr := c.resolveBearerToken(ctx, true); rErr != nil {
			return rErr
		}
	}
	return nil
}

func (c *Client) DoJSON(ctx context.Context, opts RequestOptions, out any) error {
	raw, _, err := c.DoBytes(ctx, opts)
	if err != nil {
		return err
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s %s JSON response: %w", opts.Method, opts.Path, err)
	}
	return nil
}

func (c *Client) GetJSON(ctx context.Context, path string, query url.Values, out any) error {
	return c.DoJSON(ctx, RequestOptions{
		Method: http.MethodGet,
		Path:   path,
		Query:  query,
	}, out)
}

func (c *Client) GetPublicJSON(ctx context.Context, path string, query url.Values, out any) error {
	return c.DoJSON(ctx, RequestOptions{
		Method: http.MethodGet,
		Path:   path,
		Query:  query,
		NoAuth: true,
	}, out)
}

func (c *Client) PostJSON(ctx context.Context, path string, query url.Values, body any, out any) error {
	return c.DoJSON(ctx, RequestOptions{
		Method: http.MethodPost,
		Path:   path,
		Query:  query,
		Body:   body,
	}, out)
}

func (c *Client) PatchJSON(ctx context.Context, path string, query url.Values, body any, out any) error {
	return c.DoJSON(ctx, RequestOptions{
		Method: http.MethodPatch,
		Path:   path,
		Query:  query,
		Body:   body,
	}, out)
}

func (c *Client) DeleteJSON(ctx context.Context, path string, query url.Values, body any, out any) error {
	return c.DoJSON(ctx, RequestOptions{
		Method: http.MethodDelete,
		Path:   path,
		Query:  query,
		Body:   body,
	}, out)
}

func parseHTTPFailure(status int, rawBody []byte) error {
	trimmed := strings.TrimSpace(string(rawBody))
	apiErr := &APIError{
		StatusCode: status,
		RawBody:    trimmed,
	}
	if trimmed == "" {
		apiErr.Message = http.StatusText(status)
		return apiErr
	}
	var payload struct {
		Code             string         `json:"code"`
		Error            any            `json:"error"`
		ErrorDescription string         `json:"error_description"`
		Params           map[string]any `json:"params"`
		Message          string         `json:"message"`
	}
	if json.Unmarshal(rawBody, &payload) == nil {
		apiErr.Code = render.Sanitize(strings.TrimSpace(payload.Code))
		apiErr.Params = payload.Params
		switch ev := payload.Error.(type) {
		case string:
			if payload.ErrorDescription != "" {
				if apiErr.Code == "" {
					apiErr.Code = render.Sanitize(strings.TrimSpace(ev))
				}
				apiErr.Message = render.Truncate(payload.ErrorDescription, 240)
			} else {
				apiErr.Message = render.Truncate(ev, 240)
			}
		case map[string]any:
			if msg, ok := ev["message"].(string); ok {
				apiErr.Message = render.Truncate(msg, 240)
			}
		}
		if apiErr.Message == "" && payload.Message != "" {
			apiErr.Message = render.Truncate(payload.Message, 240)
		}
	}
	if apiErr.Message == "" {
		apiErr.Message = render.Truncate(trimmed, 240)
	}
	return apiErr
}
