package cli

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/towardstrust/cli/pkg/flagx"
	"github.com/towardstrust/cli/pkg/render"
)

type WorkspaceTokenItem struct {
	ID              int64      `json:"id"`
	CustomerID      int64      `json:"customerId"`
	TokenPrefix     string     `json:"tokenPrefix"`
	Label           string     `json:"label,omitempty"`
	CreatedByUserID string     `json:"createdByUserId,omitempty"`
	CreatedByEmail  string     `json:"createdByEmail,omitempty"`
	CreatedAt       time.Time  `json:"createdAt"`
	RevokedByUserID string     `json:"revokedByUserId,omitempty"`
	RevokedByEmail  string     `json:"revokedByEmail,omitempty"`
	RevokedAt       *time.Time `json:"revokedAt,omitempty"`
}

func (a *App) runTokens(ctx context.Context, args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub := strings.ToLower(strings.TrimSpace(args[0]))
		switch sub {
		case "list", "ls":
			return a.runTokensList(ctx, args[1:])
		case "create", "issue", "add":
			return a.runTokenCreate(ctx, args[1:])
		case "revoke", "delete", "rm":
			return a.runTokenRevoke(ctx, args[1:])
		default:
			return usageErrorf("unknown tokens subcommand %q (expected list, create, or revoke)", args[0])
		}
	}
	return a.runTokensList(ctx, args)
}

func (a *App) runTokensList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tokens list", flag.ContinueOnError)
	var (
		orgFlag        int64
		includeRevoked bool
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.BoolVar(&includeRevoked, "all", false, "Include revoked tokens")

	if _, err := flagx.ParseInterspersed(fs, args); err != nil {
		if err == flagx.ErrHelp {
			w := a.Deps.Out
			p := a.Printer
			fmt.Fprintf(w, "%s\n  tt tokens [list | create <label> | revoke <tokenId>] [--org <id>]\n\n", p.Bold("USAGE"))
			fmt.Fprintln(w, "Manage server-side /prevent & /assessment workspace API tokens (Owner).")
			fmt.Fprintf(w, "\n%s\n", p.Bold("SUBCOMMANDS"))
			fmt.Fprintln(w, "  list [--all]           List active (or all) workspace API tokens")
			fmt.Fprintln(w, "  create <label>         Issue a new workspace API token and print its secret once")
			fmt.Fprintln(w, "  revoke <tokenId>       Revoke an existing workspace API token")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}

	orgID, err := a.ResolveOrgID(ctx, orgFlag)
	if err != nil {
		return err
	}

	var resp struct {
		Tokens []WorkspaceTokenItem `json:"tokens"`
	}
	if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d/tokens", orgID), nil, &resp); err != nil {
		return err
	}

	tokens := resp.Tokens
	if !includeRevoked {
		active := make([]WorkspaceTokenItem, 0, len(tokens))
		for _, t := range tokens {
			if t.RevokedAt == nil {
				active = append(active, t)
			}
		}
		tokens = active
	}

	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{
			"customerId": orgID,
			"count":      len(tokens),
			"tokens":     tokens,
		})
	}
	if len(tokens) == 0 {
		fmt.Fprintf(a.Deps.Out, "No active workspace API tokens for organization #%d. Create one with 'tt tokens create \"Production API\"'.\n", orgID)
		return nil
	}

	rows := make([][]string, 0, len(tokens))
	for _, t := range tokens {
		status := a.Printer.Green("ACTIVE")
		if t.RevokedAt != nil {
			status = a.Printer.Red("REVOKED")
		}
		creator := t.CreatedByEmail
		if creator == "" {
			creator = t.CreatedByUserID
		}
		rows = append(rows, []string{
			strconv.FormatInt(t.ID, 10),
			t.TokenPrefix + "…",
			t.Label,
			status,
			render.Truncate(creator, 28),
			t.CreatedAt.UTC().Format("2006-01-02 15:04"),
		})
	}
	a.Printer.Table([]string{"ID", "Prefix", "Label", "Status", "Created By", "Created (UTC)"}, rows)
	return nil
}

func (a *App) runTokenCreate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tokens create", flag.ContinueOnError)
	var (
		orgFlag int64
		label   string
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.StringVar(&label, "label", "", "Descriptive token label")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt tokens create <label> [--org <id>]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if label == "" && len(pos) > 0 {
		label = strings.TrimSpace(strings.Join(pos, " "))
	}
	if strings.TrimSpace(label) == "" {
		return usageErrorf("usage: tt tokens create <label> [--org <id>]")
	}

	orgID, err := a.ResolveOrgID(ctx, orgFlag)
	if err != nil {
		return err
	}

	var resp struct {
		Secret string             `json:"secret"`
		Token  WorkspaceTokenItem `json:"token"`
	}
	if err := a.Client.PostJSON(ctx, fmt.Sprintf("/v1/customers/%d/tokens", orgID), nil, map[string]any{
		"label": strings.TrimSpace(label),
	}, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}

	fmt.Fprintf(a.Deps.Out, "%s Created workspace API token #%d (%s) for organization #%d.\n\n",
		a.Printer.Green("✓"),
		resp.Token.ID,
		a.Printer.Bold(resp.Token.Label),
		orgID,
	)
	fmt.Fprintf(a.Deps.Out, "  %s  %s\n\n", a.Printer.Dim("Secret (shown once):"), a.Printer.Bold(resp.Secret))
	fmt.Fprintln(a.Deps.Out, "Store this token securely; TowardsTrust only retains a SHA-256 hash and cannot display it again.")
	return nil
}

func (a *App) runTokenRevoke(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tokens revoke", flag.ContinueOnError)
	var (
		orgFlag int64
		yes     bool
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.BoolVar(&yes, "yes", false, "Skip interactive confirmation prompt")
	fs.BoolVar(&yes, "y", false, "Skip interactive confirmation prompt")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt tokens revoke <tokenId> [--org <id>] [--yes]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) != 1 {
		return usageErrorf("usage: tt tokens revoke <tokenId> [--org <id>] [--yes]")
	}
	tokID, pErr := strconv.ParseInt(strings.TrimSpace(pos[0]), 10, 64)
	if pErr != nil || tokID <= 0 {
		return usageErrorf("invalid numeric tokenId %q", pos[0])
	}

	orgID, err := a.ResolveOrgID(ctx, orgFlag)
	if err != nil {
		return err
	}

	ok, err := a.ConfirmDestructiveAction(fmt.Sprintf("Revoke workspace API token #%d in organization #%d?", tokID, orgID), yes)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(a.Deps.ErrOut, "Cancelled.")
		return nil
	}

	var resp struct {
		Token WorkspaceTokenItem `json:"token"`
	}
	if err := a.Client.DeleteJSON(ctx, fmt.Sprintf("/v1/customers/%d/tokens/%d", orgID, tokID), nil, nil, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}
	fmt.Fprintf(a.Deps.Out, "%s Revoked workspace API token #%d (%s…).\n",
		a.Printer.Green("✓"),
		resp.Token.ID,
		render.Sanitize(resp.Token.TokenPrefix),
	)
	return nil
}
