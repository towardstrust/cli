package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/towardstrust/cli/pkg/client"
	"github.com/towardstrust/cli/pkg/config"
	"github.com/towardstrust/cli/pkg/flagx"
	"github.com/towardstrust/cli/pkg/render"
)

var (
	Version = "dev"
	Commit  = "local"
)

type ExtraCommand struct {
	Name    string
	Aliases []string
	Section string
	Summary string
	Run     func(ctx context.Context, app *App, args []string) error
}

type RuntimeDeps struct {
	In                   io.Reader
	Out                  io.Writer
	ErrOut               io.Writer
	HTTPClient           *http.Client
	ConfigPath           string
	OpenBrowser          func(targetURL string) error
	FallbackTokenEnvVars []string
	ExtraCommands        []ExtraCommand
	RootBanner           string
}

type App struct {
	Deps           RuntimeDeps
	Store          *config.Store
	Client         *client.Client
	Printer        *render.Printer
	ProfileName    string
	OrgOverride    int64
	APIURLOverride string
	TokenOverride  string
	JSONOutput     bool
	NoColor        bool
	NonInteractive bool
}

func Run(ctx context.Context, rawArgs []string, deps RuntimeDeps) int {
	if deps.In == nil {
		deps.In = os.Stdin
	}
	if deps.Out == nil {
		deps.Out = os.Stdout
	}
	if deps.ErrOut == nil {
		deps.ErrOut = os.Stderr
	}

	gOpts, remArgs, gErr := extractGlobalOptions(rawArgs)
	if gErr != nil {
		fmt.Fprintf(deps.ErrOut, "error: %s\n", render.SanitizeMultiline(gErr.Error()))
		return 2
	}

	printer := render.NewPrinter(deps.Out, deps.ErrOut, gOpts.jsonOut, gOpts.noColor)

	if gOpts.showVersion {
		if gOpts.jsonOut {
			_ = printer.WriteJSON(map[string]string{
				"version": Version,
				"commit":  Commit,
			})
		} else {
			fmt.Fprintf(deps.Out, "tt version %s (%s)\n", Version, Commit)
		}
		return 0
	}

	if len(remArgs) == 0 {
		printRootUsage(deps.Out, printer, deps)
		return 0
	}

	isHelpInvocation := gOpts.showHelp || (len(remArgs) > 0 && strings.EqualFold(strings.TrimSpace(remArgs[0]), "help"))
	var store *config.Store
	var loadErr error
	if strings.TrimSpace(deps.ConfigPath) != "" {
		store, loadErr = config.LoadFromPath(deps.ConfigPath)
	} else {
		store, loadErr = config.Load()
	}
	if loadErr != nil {
		if isHelpInvocation {
			store = &config.Store{
				ActiveProfile: config.DefaultProfileName,
				Profiles:      make(map[string]config.Profile),
			}
		} else {
			fmt.Fprintf(deps.ErrOut, "error: %s\n", render.SanitizeMultiline(loadErr.Error()))
			return 1
		}
	}

	orgOverride := gOpts.orgID
	if orgOverride == 0 {
		if envOrg := strings.TrimSpace(os.Getenv("TT_ORG")); envOrg != "" {
			parsedOrg, pErr := strconv.ParseInt(envOrg, 10, 64)
			if pErr != nil || parsedOrg < 0 {
				fmt.Fprintf(deps.ErrOut, "error: invalid TT_ORG %q (expected numeric organization ID)\n", envOrg)
				return 2
			}
			orgOverride = parsedOrg
		}
	}

	profName := store.EffectiveProfileName(gOpts.profile)
	apiCli := client.New(client.Options{
		Store:                store,
		ProfileName:          profName,
		APIURLOverride:       gOpts.apiURL,
		TokenOverride:        gOpts.token,
		FallbackTokenEnvVars: deps.FallbackTokenEnvVars,
		HTTPClient:           deps.HTTPClient,
		In:                   deps.In,
		ErrOut:               deps.ErrOut,
		NonInteractive:       gOpts.nonInteractive,
		UserAgent:            fmt.Sprintf("tt-cli/%s", Version),
	})

	app := &App{
		Deps:           deps,
		Store:          store,
		Client:         apiCli,
		Printer:        printer,
		ProfileName:    profName,
		OrgOverride:    orgOverride,
		APIURLOverride: gOpts.apiURL,
		TokenOverride:  gOpts.token,
		JSONOutput:     gOpts.jsonOut,
		NoColor:        gOpts.noColor,
		NonInteractive: gOpts.nonInteractive,
	}

	cmd := strings.ToLower(strings.TrimSpace(remArgs[0]))
	cmdArgs := remArgs[1:]
	if gOpts.showHelp {
		cmdArgs = appendHelpFlag(cmdArgs)
	}

	var err error
	switch cmd {
	case "help":
		if len(cmdArgs) == 0 {
			printRootUsage(deps.Out, printer, deps)
			return 0
		}
		return Run(ctx, appendHelpFlag(cmdArgs), deps)
	case "version":
		if gOpts.jsonOut {
			_ = printer.WriteJSON(map[string]string{
				"version": Version,
				"commit":  Commit,
			})
		} else {
			fmt.Fprintf(deps.Out, "tt version %s (%s)\n", Version, Commit)
		}
		return 0

	// Auth & profiles
	case "login":
		err = app.runLogin(ctx, cmdArgs)
	case "logout":
		err = app.runLogout(ctx, cmdArgs)
	case "whoami":
		err = app.runWhoami(ctx, cmdArgs)
	case "auth":
		err = app.runAuth(ctx, cmdArgs)

	// Edge status & workspace traffic
	case "status":
		err = app.runStatus(ctx, cmdArgs)
	case "overview":
		err = app.runOverview(ctx, cmdArgs)
	case "health":
		err = app.runWorkspaceHealth(ctx, cmdArgs)
	case "requests", "request", "req":
		err = app.runDomainRequests(ctx, cmdArgs)

	// Organizations, domains, tokens, usage & billing
	case "orgs", "org", "organizations", "organization":
		err = app.runOrgs(ctx, cmdArgs)
	case "domains", "domain":
		err = app.runDomains(ctx, cmdArgs)
	case "tokens", "token":
		err = app.runTokens(ctx, cmdArgs)
	case "usage":
		err = app.runUsage(ctx, cmdArgs)
	case "billing", "invoices":
		if cmd == "invoices" {
			cmdArgs = append([]string{"invoices"}, cmdArgs...)
		}
		err = app.runBilling(ctx, cmdArgs)

	default:
		matchedExtra := false
		for _, extra := range deps.ExtraCommands {
			if strings.EqualFold(extra.Name, cmd) || slices.ContainsFunc(extra.Aliases, func(al string) bool {
				return strings.EqualFold(al, cmd)
			}) {
				matchedExtra = true
				err = extra.Run(ctx, app, cmdArgs)
				break
			}
		}
		if !matchedExtra {
			fmt.Fprintf(deps.ErrOut, "error: unknown command %q\n\nRun 'tt --help' for usage.\n", remArgs[0])
			return 2
		}
	}

	if err != nil {
		if errors.Is(err, flagx.ErrHelp) || errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var usageErr *UsageError
		if errors.As(err, &usageErr) {
			fmt.Fprintf(deps.ErrOut, "error: %s\n", render.SanitizeMultiline(usageErr.Message))
			return 2
		}
		fmt.Fprintf(deps.ErrOut, "error: %s\n", render.SanitizeMultiline(err.Error()))
		return 1
	}
	return 0
}

type UsageError struct {
	Message string
}

func (e *UsageError) Error() string {
	return e.Message
}

func UsageErrorf(format string, args ...any) error {
	return &UsageError{Message: fmt.Sprintf(format, args...)}
}

func usageErrorf(format string, args ...any) error {
	return UsageErrorf(format, args...)
}

func (a *App) ConfirmDestructiveAction(prompt string, yesFlag bool) (bool, error) {
	if yesFlag {
		return true, nil
	}
	if a.NonInteractive || !render.IsTerminalReader(a.Deps.In) {
		return false, UsageErrorf("confirmation required; re-run interactively or pass --yes")
	}
	fmt.Fprintf(a.Deps.ErrOut, "%s [y/N]: ", prompt)
	reader := bufio.NewReader(a.Deps.In)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

type globalOptions struct {
	profile        string
	orgID          int64
	apiURL         string
	token          string
	jsonOut        bool
	noColor        bool
	nonInteractive bool
	showHelp       bool
	showVersion    bool
}

func extractGlobalOptions(args []string) (globalOptions, []string, error) {
	var g globalOptions
	rem := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			rem = append(rem, args[i:]...)
			break
		}
		switch {
		case arg == "--json":
			g.jsonOut = true
		case arg == "--no-color":
			g.noColor = true
		case arg == "--non-interactive":
			g.nonInteractive = true
		case arg == "-v" || arg == "--version":
			if len(rem) == 0 {
				g.showVersion = true
			} else {
				rem = append(rem, arg)
			}
		case arg == "-h" || arg == "--help" || arg == "-help":
			g.showHelp = true
		case arg == "--profile" || strings.HasPrefix(arg, "--profile="):
			val, nextIdx, err := consumeStringFlag(args, i, "--profile")
			if err != nil {
				return g, nil, err
			}
			g.profile = val
			i = nextIdx
		case arg == "--org" || strings.HasPrefix(arg, "--org="):
			val, nextIdx, err := consumeStringFlag(args, i, "--org")
			if err != nil {
				return g, nil, err
			}
			parsed, pErr := strconv.ParseInt(val, 10, 64)
			if pErr != nil || parsed <= 0 {
				return g, nil, fmt.Errorf("invalid --org value %q (expected positive numeric organization ID)", val)
			}
			g.orgID = parsed
			i = nextIdx
		case arg == "--api-url" || strings.HasPrefix(arg, "--api-url="):
			val, nextIdx, err := consumeStringFlag(args, i, "--api-url")
			if err != nil {
				return g, nil, err
			}
			g.apiURL = val
			i = nextIdx
		case arg == "--url" || strings.HasPrefix(arg, "--url="):
			val, nextIdx, err := consumeStringFlag(args, i, "--url")
			if err != nil {
				return g, nil, err
			}
			g.apiURL = val
			i = nextIdx
		case arg == "--token" || strings.HasPrefix(arg, "--token="):
			val, nextIdx, err := consumeStringFlag(args, i, "--token")
			if err != nil {
				return g, nil, err
			}
			g.token = val
			i = nextIdx
		case arg == "-o" || arg == "--output" || strings.HasPrefix(arg, "--output="):
			flagName := "--output"
			if arg == "-o" {
				flagName = "-o"
			}
			val, nextIdx, err := consumeStringFlag(args, i, flagName)
			if err != nil {
				return g, nil, err
			}
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "json":
				g.jsonOut = true
			case "table", "text", "":
				g.jsonOut = false
			default:
				return g, nil, fmt.Errorf("invalid --output format %q (expected table or json)", val)
			}
			i = nextIdx
		default:
			rem = append(rem, arg)
		}
	}
	return g, rem, nil
}

func appendHelpFlag(args []string) []string {
	for i, arg := range args {
		if arg == "--" {
			out := make([]string, 0, len(args)+1)
			out = append(out, args[:i]...)
			out = append(out, "--help")
			out = append(out, args[i:]...)
			return out
		}
	}
	out := make([]string, 0, len(args)+1)
	out = append(out, args...)
	out = append(out, "--help")
	return out
}

func consumeStringFlag(args []string, idx int, name string) (string, int, error) {
	arg := args[idx]
	if _, val, ok := strings.Cut(arg, "="); ok {
		return strings.TrimSpace(val), idx, nil
	}
	if idx+1 >= len(args) {
		return "", idx, fmt.Errorf("flag %s requires a value", name)
	}
	return strings.TrimSpace(args[idx+1]), idx + 1, nil
}

func RunWatchLoop(ctx context.Context, out io.Writer, isTTY bool, interval time.Duration, fn func() error) error {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	for {
		if isTTY {
			fmt.Fprint(out, "\x1b[H\x1b[2J")
		}
		if err := fn(); err != nil {
			return err
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func printRootUsage(w io.Writer, p *render.Printer, deps RuntimeDeps) {
	banner := strings.TrimSpace(deps.RootBanner)
	if banner == "" {
		banner = "TowardsTrust CLI"
	}
	fmt.Fprintf(w, "%s — %s\n\n", p.Bold("tt"), banner)
	fmt.Fprintf(w, "%s\n  tt <command> [subcommand] [flags]\n\n", p.Bold("USAGE"))

	fmt.Fprintf(w, "%s\n", p.Bold("AUTHENTICATION"))
	fmt.Fprintln(w, "  login           Authenticate via browser OAuth 2.1 PKCE (or store --token)")
	fmt.Fprintln(w, "  logout          Remove stored credentials for a profile")
	fmt.Fprintln(w, "  whoami          Display your authenticated account and organization memberships")
	fmt.Fprintln(w, "  auth            Manage CLI profiles and session state (login, logout, status, profiles, use)")

	fmt.Fprintf(w, "\n%s\n", p.Bold("DOMAINS & TRAFFIC"))
	fmt.Fprintln(w, "  domains         List, inspect, add, verify Anycast DNS health, and delete domains")
	fmt.Fprintln(w, "  overview        Traffic summary across human, bot, AI agent, CVE, and ad traffic")
	fmt.Fprintln(w, "  health          Live edge request throughput across your domains and PoPs (--watch)")
	fmt.Fprintln(w, "  requests        Inspect and live-tail (--follow) identities, assessments, and security events")
	fmt.Fprintln(w, "  status          Public TowardsTrust edge PoP availability (/v1/status)")

	fmt.Fprintf(w, "\n%s\n", p.Bold("WORKSPACE, TOKENS & BILLING"))
	fmt.Fprintln(w, "  orgs            List organizations, inspect settings, view audit logs, or set default org")
	fmt.Fprintln(w, "  tokens          List, create, and revoke workspace API tokens (Owner)")
	fmt.Fprintln(w, "  usage           Inspect monthly request quota consumption and time-series usage")
	fmt.Fprintln(w, "  billing         View subscription plan, payment summary, and invoice history")

	if len(deps.ExtraCommands) > 0 {
		sections := make(map[string][]ExtraCommand)
		var sectionOrder []string
		for _, extra := range deps.ExtraCommands {
			sec := strings.TrimSpace(extra.Section)
			if sec == "" {
				sec = "EXTENSIONS"
			}
			if _, seen := sections[sec]; !seen {
				sectionOrder = append(sectionOrder, sec)
			}
			sections[sec] = append(sections[sec], extra)
		}
		for _, sec := range sectionOrder {
			fmt.Fprintf(w, "\n%s\n", p.Bold(sec))
			for _, extra := range sections[sec] {
				fmt.Fprintf(w, "  %-15s %s\n", extra.Name, extra.Summary)
			}
		}
	}

	fmt.Fprintf(w, "\n%s\n", p.Bold("GLOBAL FLAGS"))
	fmt.Fprintln(w, "  --org <id>           Organization ID override (default: profile default or $TT_ORG)")
	fmt.Fprintln(w, "  --profile <name>     Configuration profile (default: \"default\" or $TT_PROFILE)")
	fmt.Fprintln(w, "  --api-url <url>      Control-plane API origin (default: https://api.towardstrust.io or $TT_API_URL)")
	fmt.Fprintln(w, "  --token <token>      Explicit bearer or refresh token override ($TT_TOKEN)")
	fmt.Fprintln(w, "  --json, -o json      Emit structured JSON output for scripting")
	fmt.Fprintln(w, "  --no-color           Disable ANSI colors")
	fmt.Fprintln(w, "  --non-interactive    Never prompt on stdin (e.g. for step-up or confirmation)")
	fmt.Fprintln(w, "  -v, --version        Print CLI version")
	fmt.Fprintln(w, "  -h, --help           Show help for any command")
}
