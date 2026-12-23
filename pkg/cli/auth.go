package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/towardstrust/cli/pkg/auth"
	"github.com/towardstrust/cli/pkg/client"
	"github.com/towardstrust/cli/pkg/config"
	"github.com/towardstrust/cli/pkg/flagx"
	"github.com/towardstrust/cli/pkg/render"
)

type WhoamiOrganization struct {
	ID           int64    `json:"id"`
	Name         string   `json:"name"`
	Subscription string   `json:"subscription"`
	Roles        []string `json:"roles"`
	IsOwner      bool     `json:"isOwner"`
	IsFinance    bool     `json:"isFinance"`
	IsViewer     bool     `json:"isViewer"`
	DomainCount  int      `json:"domainCount"`
}

type WhoamiResponse struct {
	UserID        string               `json:"userId"`
	Email         string               `json:"email"`
	Role          string               `json:"role"`
	IsAdmin       bool                 `json:"isAdmin"`
	AuthMethod    string               `json:"authMethod"`
	Environment   string               `json:"environment"`
	ExpiresAt     int64                `json:"expiresAt,omitempty"`
	Organizations []WhoamiOrganization `json:"organizations,omitempty"`
}

func (a *App) runAuth(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return a.runWhoami(ctx, nil)
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	if sub == "-h" || sub == "--help" {
		a.printAuthUsage()
		return nil
	}
	switch sub {
	case "login":
		return a.runLogin(ctx, args[1:])
	case "logout":
		return a.runLogout(ctx, args[1:])
	case "status", "whoami":
		return a.runWhoami(ctx, args[1:])
	case "profiles", "list":
		return a.runAuthProfiles(args[1:])
	case "use", "switch":
		return a.runAuthUse(args[1:])
	default:
		return usageErrorf("unknown auth subcommand %q (expected login, logout, status, profiles, or use)", args[0])
	}
}

func (a *App) printAuthUsage() {
	w := a.Deps.Out
	p := a.Printer
	fmt.Fprintf(w, "%s\n  tt auth <subcommand> [flags]\n\n", p.Bold("USAGE"))
	fmt.Fprintf(w, "%s\n", p.Bold("SUBCOMMANDS"))
	fmt.Fprintln(w, "  login           Sign in via browser OAuth 2.1 PKCE (or store --token)")
	fmt.Fprintln(w, "  logout          Remove stored credentials for the active or specified --profile")
	fmt.Fprintln(w, "  status          Show active profile and verify session")
	fmt.Fprintln(w, "  profiles        List configured CLI profiles")
	fmt.Fprintln(w, "  use <profile>   Switch the default active CLI profile")
}

func (a *App) runLogin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	var (
		siteOrigin      string
		clientName      string
		noBrowser       bool
		timeout         time.Duration
		makeActive      bool
		tokenStdin      bool
		staticTokenMode bool
	)
	fs.StringVar(&siteOrigin, "site-origin", "", "Override Console site origin in local dev (e.g. http://localhost:3000)")
	fs.StringVar(&clientName, "client-name", "", "Custom client label shown on the Console consent card")
	fs.BoolVar(&noBrowser, "no-browser", false, "Print the authorization URL without opening a browser automatically")
	fs.DurationVar(&timeout, "timeout", 5*time.Minute, "Maximum time to wait for browser authorization")
	fs.BoolVar(&makeActive, "activate", true, "Set this profile as the active default profile")
	fs.BoolVar(&tokenStdin, "token-stdin", false, "Read token from standard input")
	fs.BoolVar(&staticTokenMode, "static-token", false, "Save a token from --token-stdin, $TT_TOKEN, or --token")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			w := a.Deps.Out
			p := a.Printer
			fmt.Fprintf(w, "%s\n  tt login [flags]\n\n", p.Bold("USAGE"))
			fmt.Fprintln(w, "Authenticate tt with your TowardsTrust account via browser OAuth 2.1 PKCE.")
			fmt.Fprintln(w, "For headless automation, you can also store a token via '--token-stdin' or 'TT_TOKEN=... tt login --static-token'.")
			fmt.Fprintf(w, "\n%s\n", p.Bold("FLAGS"))
			fmt.Fprintln(w, "  --api-url <url>        Control-plane API URL (default: https://api.towardstrust.io)")
			fmt.Fprintln(w, "  --site-origin <url>    Local dev site origin override (e.g. http://localhost:3000)")
			fmt.Fprintln(w, "  --profile <name>       Profile name to save credentials under (default: \"default\")")
			fmt.Fprintln(w, "  --token-stdin          Read token from stdin (avoids exposing token in process list)")
			fmt.Fprintln(w, "  --static-token         Save token from $TT_TOKEN (or --token-stdin)")
			fmt.Fprintln(w, "  --token <token>        Save an explicit token instead of launching browser OAuth")
			fmt.Fprintln(w, "  --client-name <label>  Client label shown on the Console consent screen")
			fmt.Fprintln(w, "  --no-browser           Do not open browser automatically; print URL only")
			fmt.Fprintln(w, "  --timeout <duration>   Browser callback timeout (default: 5m)")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected argument %q", pos[0])
	}

	validatedURL, vErr := a.Client.ResolveBaseURL()
	if vErr != nil {
		return usageErrorf("%v", vErr)
	}
	if strings.TrimSpace(siteOrigin) != "" {
		cleanSite, sErr := config.ValidateBaseURL(siteOrigin)
		if sErr != nil {
			return usageErrorf("invalid --site-origin: %v", sErr)
		}
		siteOrigin = cleanSite
	}

	staticTok := strings.TrimSpace(a.TokenOverride)
	if tokenStdin {
		if staticTok != "" {
			return usageErrorf("cannot combine --token and --token-stdin")
		}
		if a.Deps.In == nil {
			return usageErrorf("--token-stdin specified, but stdin is unavailable")
		}
		rawTok, readErr := io.ReadAll(io.LimitReader(a.Deps.In, 16*1024))
		if readErr != nil {
			return fmt.Errorf("read token from stdin: %w", readErr)
		}
		staticTok = strings.TrimSpace(string(rawTok))
		if staticTok == "" {
			return usageErrorf("--token-stdin specified, but stdin was empty")
		}
	} else if staticTokenMode && staticTok == "" {
		staticTok = a.Client.ResolveExplicitOrEnvToken()
		if staticTok == "" {
			return usageErrorf("--static-token requires --token-stdin, $TT_TOKEN, or --token")
		}
	}

	if staticTok != "" {
		probeCli := client.New(client.Options{
			APIURLOverride:       validatedURL,
			TokenOverride:        staticTok,
			FallbackTokenEnvVars: a.Deps.FallbackTokenEnvVars,
			HTTPClient:           a.Deps.HTTPClient,
			NonInteractive:       true,
		})
		prof := config.Profile{
			APIURL:     validatedURL,
			SiteOrigin: siteOrigin,
		}
		if strings.HasPrefix(staticTok, "tt_cli_rt_") {
			exchanged, exErr := probeCli.ExchangeRefreshToken(ctx, validatedURL, staticTok)
			if exErr != nil {
				return fmt.Errorf("verify refresh token against %s: %w", validatedURL, exErr)
			}
			expSec := exchanged.ExpiresIn
			if expSec <= 0 {
				expSec = 3600
			}
			rt := staticTok
			if strings.TrimSpace(exchanged.RefreshToken) != "" {
				rt = strings.TrimSpace(exchanged.RefreshToken)
			}
			prof.AccessToken = strings.TrimSpace(exchanged.AccessToken)
			prof.RefreshToken = rt
			prof.ExpiresAt = time.Now().UTC().Add(time.Duration(expSec) * time.Second)
			probeCli = client.New(client.Options{
				APIURLOverride:       validatedURL,
				TokenOverride:        prof.AccessToken,
				FallbackTokenEnvVars: a.Deps.FallbackTokenEnvVars,
				HTTPClient:           a.Deps.HTTPClient,
				NonInteractive:       true,
			})
		} else {
			prof.StaticToken = staticTok
		}
		var who WhoamiResponse
		if err := probeCli.GetJSON(ctx, "/v1/auth/cli/whoami", nil, &who); err != nil {
			return fmt.Errorf("verify token against %s: %w", validatedURL, err)
		}
		prof.UserID = who.UserID
		prof.Email = who.Email
		if len(who.Organizations) == 1 {
			prof.DefaultOrgID = who.Organizations[0].ID
		}
		if a.OrgOverride > 0 {
			prof.DefaultOrgID = a.OrgOverride
		}
		a.Store.SetProfile(a.ProfileName, prof, makeActive)
		if err := a.Store.Save(); err != nil {
			return err
		}
		if a.JSONOutput {
			return a.Printer.WriteJSON(map[string]any{
				"status":        "authenticated",
				"profile":       a.ProfileName,
				"apiUrl":        validatedURL,
				"userId":        who.UserID,
				"email":         who.Email,
				"authMethod":    who.AuthMethod,
				"environment":   who.Environment,
				"organizations": who.Organizations,
			})
		}
		idLabel := who.Email
		if idLabel == "" {
			idLabel = who.UserID
		}
		fmt.Fprintf(a.Deps.Out, "%s Authenticated profile %s as %s (%s)\n",
			a.Printer.Green("✓"),
			a.Printer.Bold(a.ProfileName),
			a.Printer.Bold(idLabel),
			validatedURL,
		)
		return nil
	}

	prof, err := auth.RunBrowserLogin(ctx, auth.BrowserLoginOptions{
		APIURL:      validatedURL,
		SiteOrigin:  siteOrigin,
		ClientName:  clientName,
		NoBrowser:   noBrowser,
		Timeout:     timeout,
		OpenBrowser: a.Deps.OpenBrowser,
		APIClient:   a.Client,
		Out:         a.Deps.ErrOut,
	})
	if err != nil {
		return err
	}
	if a.OrgOverride > 0 {
		prof.DefaultOrgID = a.OrgOverride
	}

	a.Store.SetProfile(a.ProfileName, prof, makeActive)
	if err := a.Store.Save(); err != nil {
		return err
	}

	// Best-effort auto-select single organization if none set yet
	if prof.DefaultOrgID == 0 {
		var who WhoamiResponse
		if wErr := a.Client.GetJSON(ctx, "/v1/auth/cli/whoami", nil, &who); wErr == nil && len(who.Organizations) == 1 {
			a.Store.SetDefaultOrgID(a.ProfileName, who.Organizations[0].ID)
			_ = a.Store.Save()
		}
	}

	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{
			"status":    "authenticated",
			"profile":   a.ProfileName,
			"apiUrl":    prof.APIURL,
			"userId":    prof.UserID,
			"email":     prof.Email,
			"expiresAt": prof.ExpiresAt,
		})
	}
	idLabel := prof.Email
	if idLabel == "" {
		idLabel = prof.UserID
	}
	fmt.Fprintf(a.Deps.Out, "%s Authenticated profile %s as %s (%s)\n",
		a.Printer.Green("✓"),
		a.Printer.Bold(a.ProfileName),
		a.Printer.Bold(idLabel),
		prof.APIURL,
	)
	return nil
}

func (a *App) runLogout(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	var all bool
	fs.BoolVar(&all, "all", false, "Remove all saved CLI profiles")
	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt logout [--profile <name>] [--all]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	targetProf := a.ProfileName
	if len(pos) > 0 {
		targetProf = strings.TrimSpace(pos[0])
	}
	if all {
		a.Store.Profiles = make(map[string]config.Profile)
		a.Store.ActiveProfile = config.DefaultProfileName
		if err := a.Store.Save(); err != nil {
			return err
		}
		if a.JSONOutput {
			return a.Printer.WriteJSON(map[string]any{"status": "logged_out", "all": true})
		}
		fmt.Fprintf(a.Deps.Out, "%s Removed all saved CLI profiles.\n", a.Printer.Green("✓"))
		return nil
	}

	removed := a.Store.DeleteProfile(targetProf)
	if err := a.Store.Save(); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{
			"status":  "logged_out",
			"profile": targetProf,
			"removed": removed,
		})
	}
	if removed {
		fmt.Fprintf(a.Deps.Out, "%s Logged out profile %s.\n", a.Printer.Green("✓"), a.Printer.Bold(targetProf))
	} else {
		fmt.Fprintf(a.Deps.Out, "Profile %q had no stored credentials.\n", targetProf)
	}
	return nil
}

func (a *App) runWhoami(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	if _, err := flagx.ParseInterspersed(fs, args); err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt whoami [--profile <name>]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}

	var who WhoamiResponse
	if err := a.Client.GetJSON(ctx, "/v1/auth/cli/whoami", nil, &who); err != nil {
		return err
	}

	prof, hasProf := a.Store.GetProfile(a.ProfileName)
	defaultOrgID := a.OrgOverride
	if defaultOrgID == 0 && hasProf {
		defaultOrgID = prof.DefaultOrgID
	}
	if defaultOrgID == 0 && len(who.Organizations) == 1 {
		defaultOrgID = who.Organizations[0].ID
	}

	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{
			"profile":       a.ProfileName,
			"apiUrl":        a.Client.BaseURL(),
			"configPath":    a.Store.Path(),
			"defaultOrgId":  defaultOrgID,
			"userId":        who.UserID,
			"email":         who.Email,
			"role":          who.Role,
			"isAdmin":       who.IsAdmin,
			"authMethod":    who.AuthMethod,
			"environment":   who.Environment,
			"expiresAt":     who.ExpiresAt,
			"organizations": who.Organizations,
		})
	}

	roleVal := who.Role
	if roleVal == "" {
		if who.IsAdmin {
			roleVal = "admin"
		} else {
			roleVal = "user"
		}
	}
	kvs := []render.KV{
		{Key: "Profile", Value: a.Printer.Bold(a.ProfileName)},
		{Key: "API Origin", Value: a.Client.BaseURL()},
		{Key: "Environment", Value: strings.ToUpper(who.Environment)},
		{Key: "User ID", Value: who.UserID},
		{Key: "Email", Value: who.Email},
		{Key: "Account Role", Value: a.Printer.StatusBadge(roleVal)},
		{Key: "Auth Method", Value: who.AuthMethod},
	}
	if defaultOrgID > 0 {
		kvs = append(kvs, render.KV{Key: "Default Org", Value: strconv.FormatInt(defaultOrgID, 10)})
	}
	if hasProf && !prof.ExpiresAt.IsZero() && prof.StaticToken == "" {
		autoRefresh := ""
		if prof.RefreshToken != "" {
			autoRefresh = " (auto-refresh enabled)"
		}
		kvs = append(kvs, render.KV{
			Key:   "Token Expiry",
			Value: prof.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC") + autoRefresh,
		})
	}
	kvs = append(kvs, render.KV{Key: "Config File", Value: a.Store.Path()})
	a.Printer.KeyValues(kvs)

	if len(who.Organizations) > 0 {
		a.Printer.Section("Organizations")
		rows := make([][]string, 0, len(who.Organizations))
		for _, org := range who.Organizations {
			mark := ""
			if org.ID == defaultOrgID {
				mark = a.Printer.Green("*")
			}
			rolesStr := strings.Join(org.Roles, ", ")
			if rolesStr == "" {
				rolesStr = "-"
			}
			rows = append(rows, []string{
				mark,
				strconv.FormatInt(org.ID, 10),
				org.Name,
				strings.ToUpper(org.Subscription),
				rolesStr,
				strconv.Itoa(org.DomainCount),
			})
		}
		a.Printer.Table([]string{"", "ID", "Organization", "Plan", "Roles", "Domains"}, rows)
	}
	return nil
}

type redactedProfileView struct {
	Name           string     `json:"name"`
	Active         bool       `json:"active"`
	APIURL         string     `json:"apiUrl"`
	SiteOrigin     string     `json:"siteOrigin,omitempty"`
	UserID         string     `json:"userId,omitempty"`
	Email          string     `json:"email,omitempty"`
	DefaultOrgID   int64      `json:"defaultOrgId,omitempty"`
	Mode           string     `json:"mode"`
	HasCredentials bool       `json:"hasCredentials"`
	ExpiresAt      *time.Time `json:"expiresAt,omitempty"`
	UpdatedAt      *time.Time `json:"updatedAt,omitempty"`
}

func (a *App) runAuthProfiles(args []string) error {
	fs := flag.NewFlagSet("auth profiles", flag.ContinueOnError)
	if _, err := flagx.ParseInterspersed(fs, args); err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt auth profiles\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	names := a.Store.SortedProfileNames()
	if a.JSONOutput {
		views := make([]redactedProfileView, 0, len(names))
		for _, name := range names {
			p, _ := a.Store.GetProfile(name)
			mode := "oauth21-pkce"
			if strings.TrimSpace(p.StaticToken) != "" {
				mode = "static-token"
			} else if !p.HasCredentials() {
				mode = "none"
			}
			var expiresAt *time.Time
			if !p.ExpiresAt.IsZero() && strings.TrimSpace(p.StaticToken) == "" {
				exp := p.ExpiresAt.UTC()
				expiresAt = &exp
			}
			var updatedAt *time.Time
			if !p.UpdatedAt.IsZero() {
				upd := p.UpdatedAt.UTC()
				updatedAt = &upd
			}
			views = append(views, redactedProfileView{
				Name:           name,
				Active:         name == a.Store.ActiveProfile,
				APIURL:         p.NormalizedAPIURL(),
				SiteOrigin:     p.SiteOrigin,
				UserID:         p.UserID,
				Email:          p.Email,
				DefaultOrgID:   p.DefaultOrgID,
				Mode:           mode,
				HasCredentials: p.HasCredentials(),
				ExpiresAt:      expiresAt,
				UpdatedAt:      updatedAt,
			})
		}
		return a.Printer.WriteJSON(map[string]any{
			"activeProfile": a.Store.ActiveProfile,
			"profiles":      views,
		})
	}
	if len(names) == 0 {
		fmt.Fprintln(a.Deps.Out, "No profiles configured. Run 'tt login' to authenticate.")
		return nil
	}
	rows := make([][]string, 0, len(names))
	for _, name := range names {
		p, _ := a.Store.GetProfile(name)
		activeMark := ""
		if name == a.Store.ActiveProfile {
			activeMark = a.Printer.Green("*")
		}
		ident := p.Email
		if ident == "" {
			ident = p.UserID
		}
		mode := "oauth21-pkce"
		if p.StaticToken != "" {
			mode = "static-token"
		}
		orgCell := "-"
		if p.DefaultOrgID > 0 {
			orgCell = strconv.FormatInt(p.DefaultOrgID, 10)
		}
		rows = append(rows, []string{
			activeMark,
			name,
			p.NormalizedAPIURL(),
			ident,
			orgCell,
			mode,
		})
	}
	a.Printer.Table([]string{"", "Profile", "API Origin", "Account", "Default Org", "Mode"}, rows)
	return nil
}

func (a *App) runAuthUse(args []string) error {
	fs := flag.NewFlagSet("auth use", flag.ContinueOnError)
	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt auth use <profile>\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) != 1 {
		return usageErrorf("usage: tt auth use <profile>")
	}
	target := strings.TrimSpace(pos[0])
	if _, ok := a.Store.GetProfile(target); !ok {
		return fmt.Errorf("profile %q not found; run 'tt auth profiles' to list available profiles", target)
	}
	a.Store.ActiveProfile = target
	if err := a.Store.Save(); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{"activeProfile": target})
	}
	fmt.Fprintf(a.Deps.Out, "%s Switched active profile to %s.\n", a.Printer.Green("✓"), a.Printer.Bold(target))
	return nil
}
