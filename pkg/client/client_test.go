package client

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestDefaultHTTPClient_RejectsCrossOriginAndDowngradeRedirects(t *testing.T) {
	cases := []struct {
		name     string
		location string
		wantOK   bool
	}{
		{
			name:     "same-origin path redirect allowed",
			location: "https://api.towardstrust.io/v1/status",
			wantOK:   true,
		},
		{
			name:     "cross-host redirect blocked",
			location: "https://evil.attacker.example/v1/status",
			wantOK:   false,
		},
		{
			name:     "https-to-http downgrade on same host blocked",
			location: "http://api.towardstrust.io/v1/status",
			wantOK:   false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hc := defaultHTTPClient()
			hc.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/v1/start" {
					hdr := make(http.Header)
					hdr.Set("Location", tc.location)
					return &http.Response{
						StatusCode: http.StatusFound,
						Header:     hdr,
						Body:       io.NopCloser(strings.NewReader("")),
						Request:    r,
					}, nil
				}
				if !tc.wantOK {
					t.Fatalf("unexpectedly followed redirect to %s (Authorization=%q)", r.URL.String(), r.Header.Get("Authorization"))
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
					Request:    r,
				}, nil
			})

			cli := New(Options{
				APIURLOverride: "https://api.towardstrust.io",
				TokenOverride:  "secret_bearer_tok",
				HTTPClient:     hc,
			})
			var out map[string]any
			err := cli.GetJSON(context.Background(), "/v1/start", nil, &out)
			if tc.wantOK && err != nil {
				t.Fatalf("expected same-origin redirect to succeed, got %v", err)
			}
			if !tc.wantOK && (err == nil || !strings.Contains(err.Error(), "refusing cross-origin HTTP redirect")) {
				t.Fatalf("expected cross-origin/downgrade redirect error, got %v", err)
			}
		})
	}
}
