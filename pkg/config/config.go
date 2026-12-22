package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	DefaultAPIURL      = "https://api.towardstrust.io"
	DefaultProfileName = "default"
)

type Profile struct {
	APIURL       string    `json:"apiUrl"`
	SiteOrigin   string    `json:"siteOrigin,omitempty"`
	AccessToken  string    `json:"accessToken,omitempty"`
	RefreshToken string    `json:"refreshToken,omitempty"`
	ExpiresAt    time.Time `json:"expiresAt,omitempty"`
	StaticToken  string    `json:"staticToken,omitempty"`
	UserID       string    `json:"userId,omitempty"`
	Email        string    `json:"email,omitempty"`
	DefaultOrgID int64     `json:"defaultOrgId,omitempty"`
	UpdatedAt    time.Time `json:"updatedAt,omitempty"`
}

func (p Profile) NormalizedAPIURL() string {
	u := NormalizeBaseURL(p.APIURL)
	if u == "" {
		return DefaultAPIURL
	}
	return u
}

func (p Profile) HasCredentials() bool {
	return strings.TrimSpace(p.StaticToken) != "" ||
		strings.TrimSpace(p.AccessToken) != "" ||
		strings.TrimSpace(p.RefreshToken) != ""
}

func (p Profile) NeedsRefresh(now time.Time) bool {
	if strings.TrimSpace(p.StaticToken) != "" {
		return false
	}
	if strings.TrimSpace(p.AccessToken) == "" {
		return strings.TrimSpace(p.RefreshToken) != ""
	}
	if p.ExpiresAt.IsZero() {
		return false
	}
	return !now.Add(2 * time.Minute).Before(p.ExpiresAt)
}

type Store struct {
	ActiveProfile string             `json:"activeProfile"`
	Profiles      map[string]Profile `json:"profiles"`
	path          string
}

func IsLoopbackHost(hostname string) bool {
	h := strings.TrimSpace(strings.ToLower(hostname))
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil || addr.Zone() != "" {
		return false
	}
	return addr.Unmap().IsLoopback()
}

func NormalizeBaseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if !strings.Contains(trimmed, "://") {
		lower := strings.ToLower(trimmed)
		if trimmed == "127.0.0.1" ||
			strings.HasPrefix(trimmed, "127.0.0.1:") ||
			strings.HasPrefix(trimmed, "127.0.0.1/") ||
			lower == "localhost" ||
			strings.HasPrefix(lower, "localhost:") ||
			strings.HasPrefix(lower, "localhost/") ||
			trimmed == "::1" ||
			strings.HasPrefix(trimmed, "[::1]") {
			if trimmed == "::1" {
				trimmed = "http://[::1]"
			} else {
				trimmed = "http://" + trimmed
			}
		} else {
			trimmed = "https://" + trimmed
		}
	} else if idx := strings.Index(trimmed, "://"); idx > 0 {
		trimmed = strings.ToLower(trimmed[:idx]) + trimmed[idx:]
	}
	if strings.ContainsAny(trimmed, "?#") {
		return trimmed
	}
	return strings.TrimRight(trimmed, "/")
}

func ValidateBaseURL(raw string) (string, error) {
	norm := NormalizeBaseURL(raw)
	if norm == "" {
		return "", errors.New("API URL must not be empty")
	}
	if strings.ContainsAny(norm, "?#") {
		return "", fmt.Errorf("invalid API URL %q: query parameters and fragments are not permitted", raw)
	}
	parsed, err := url.Parse(norm)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return "", fmt.Errorf("invalid API URL %q", raw)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("invalid API URL %q: userinfo credentials are not permitted", raw)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || parsed.ForceQuery {
		return "", fmt.Errorf("invalid API URL %q: query parameters and fragments are not permitted", raw)
	}
	hostname := parsed.Hostname()
	if hostname == "" {
		return "", fmt.Errorf("invalid API URL %q", raw)
	}
	if parsed.Scheme == "http" && !IsLoopbackHost(hostname) {
		return "", fmt.Errorf("insecure http:// API URL %q is only permitted for loopback hosts (127.0.0.1, ::1, localhost); use https://", raw)
	}
	parsed.Host = strings.ToLower(parsed.Host)
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	parsed.RawPath = ""
	return strings.TrimRight(parsed.String(), "/"), nil
}

func ResolveConfigPath() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("TT_CONFIG_DIR")); custom != "" {
		return filepath.Join(custom, "config.json"), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "tt", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", errors.New("unable to resolve user home directory for ~/.config/tt/config.json")
	}
	return filepath.Join(home, ".config", "tt", "config.json"), nil
}

func Load() (*Store, error) {
	p, err := ResolveConfigPath()
	if err != nil {
		return nil, err
	}
	return LoadFromPath(p)
}

func LoadFromPath(path string) (*Store, error) {
	st := &Store{
		ActiveProfile: DefaultProfileName,
		Profiles:      make(map[string]Profile),
		path:          path,
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return st, nil
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if st.Profiles == nil {
		st.Profiles = make(map[string]Profile)
	}
	if strings.TrimSpace(st.ActiveProfile) == "" {
		st.ActiveProfile = DefaultProfileName
	}
	st.path = path
	return st, nil
}

func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *Store) Save() error {
	if s == nil || strings.TrimSpace(s.path) == "" {
		return errors.New("config store path is unset")
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory %s: %w", dir, err)
	}
	if s.Profiles == nil {
		s.Profiles = make(map[string]Profile)
	}
	if strings.TrimSpace(s.ActiveProfile) == "" {
		s.ActiveProfile = DefaultProfileName
	}
	encoded, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	tmpFile, err := os.CreateTemp(dir, ".config-*.json.tmp")
	if err != nil {
		return fmt.Errorf("stage config file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := func() {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmpFile.Write(encoded); err != nil {
		cleanup()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func (s *Store) EffectiveProfileName(explicit string) string {
	if clean := strings.TrimSpace(explicit); clean != "" {
		return clean
	}
	if envProf := strings.TrimSpace(os.Getenv("TT_PROFILE")); envProf != "" {
		return envProf
	}
	if s != nil && strings.TrimSpace(s.ActiveProfile) != "" {
		return strings.TrimSpace(s.ActiveProfile)
	}
	return DefaultProfileName
}

func (s *Store) GetProfile(name string) (Profile, bool) {
	if s == nil || s.Profiles == nil {
		return Profile{APIURL: DefaultAPIURL}, false
	}
	p, ok := s.Profiles[strings.TrimSpace(name)]
	if !ok {
		return Profile{APIURL: DefaultAPIURL}, false
	}
	if strings.TrimSpace(p.APIURL) == "" {
		p.APIURL = DefaultAPIURL
	}
	return p, true
}

func (s *Store) SetProfile(name string, p Profile, makeActive bool) {
	clean := strings.TrimSpace(name)
	if clean == "" {
		clean = DefaultProfileName
	}
	if s.Profiles == nil {
		s.Profiles = make(map[string]Profile)
	}
	// Preserve existing DefaultOrgID when re-authenticating the same profile unless explicitly changed.
	if p.DefaultOrgID == 0 {
		if prev, ok := s.Profiles[clean]; ok && prev.DefaultOrgID > 0 {
			p.DefaultOrgID = prev.DefaultOrgID
		}
	}
	p.APIURL = p.NormalizedAPIURL()
	p.UpdatedAt = time.Now().UTC()
	s.Profiles[clean] = p
	if makeActive || strings.TrimSpace(s.ActiveProfile) == "" {
		s.ActiveProfile = clean
	}
}

func (s *Store) SetDefaultOrgID(profileName string, orgID int64) {
	clean := strings.TrimSpace(profileName)
	if clean == "" {
		clean = DefaultProfileName
	}
	if s.Profiles == nil {
		s.Profiles = make(map[string]Profile)
	}
	prof := s.Profiles[clean]
	prof.APIURL = prof.NormalizedAPIURL()
	prof.DefaultOrgID = orgID
	prof.UpdatedAt = time.Now().UTC()
	s.Profiles[clean] = prof
}

func (s *Store) DeleteProfile(name string) bool {
	if s == nil || s.Profiles == nil {
		return false
	}
	clean := strings.TrimSpace(name)
	if _, ok := s.Profiles[clean]; !ok {
		return false
	}
	delete(s.Profiles, clean)
	if s.ActiveProfile == clean {
		names := s.SortedProfileNames()
		if len(names) > 0 {
			s.ActiveProfile = names[0]
		} else {
			s.ActiveProfile = DefaultProfileName
		}
	}
	return true
}

func (s *Store) SortedProfileNames() []string {
	if s == nil || len(s.Profiles) == 0 {
		return nil
	}
	names := make([]string, 0, len(s.Profiles))
	for k := range s.Profiles {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}
