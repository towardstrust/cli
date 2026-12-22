package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/towardstrust/cli/pkg/client"
	"github.com/towardstrust/cli/pkg/flagx"
	"github.com/towardstrust/cli/pkg/render"
)

type WorkspaceDomainItem struct {
	ID            int64  `json:"id"`
	CustomerID    int64  `json:"customerId"`
	CustomerName  string `json:"customerName,omitempty"`
	Domain        string `json:"domain"`
	Verified      bool   `json:"verified"`
	HotPathRegion string `json:"hotPathRegion,omitempty"`
	Config        struct {
		Host               string   `json:"host"`
		Compliance         string   `json:"compliance"`
		Output             string   `json:"output"`
		Options            []string `json:"options"`
		SecurityCVEEnabled bool     `json:"securityCveEnabled,omitempty"`
	} `json:"config"`
}

func (d WorkspaceDomainItem) Hostname() string {
	if h := strings.TrimSpace(d.Config.Host); h != "" {
		return h
	}
	return strings.TrimSpace(d.Domain)
}

type WorkspaceMemberItem struct {
	CustomerID   int64      `json:"customerId,omitempty"`
	UserID       string     `json:"userId"`
	Email        string     `json:"email,omitempty"`
	FirstName    string     `json:"firstName,omitempty"`
	LastName     string     `json:"lastName,omitempty"`
	IsOwner      bool       `json:"isOwner"`
	IsFinance    bool       `json:"isFinance"`
	IsViewer     bool       `json:"isViewer"`
	LastActiveAt *time.Time `json:"lastActiveAt,omitempty"`
	CreatedAt    *time.Time `json:"createdAt,omitempty"`
}

type WorkspaceBillingAddress struct {
	Name       string `json:"name,omitempty"`
	Line1      string `json:"line1,omitempty"`
	Line2      string `json:"line2,omitempty"`
	City       string `json:"city,omitempty"`
	State      string `json:"state,omitempty"`
	PostalCode string `json:"postalCode,omitempty"`
	Country    string `json:"country,omitempty"`
}

type WorkspaceOrganization struct {
	ID                       int64                    `json:"id"`
	Name                     string                   `json:"name"`
	CompanyURL               string                   `json:"companyUrl,omitempty"`
	Subscription             string                   `json:"subscription"`
	SecurityCVEEnabled       bool                     `json:"securityCveEnabled"`
	IsComplimentary          bool                     `json:"isComplimentary,omitempty"`
	ExtraDomains             int                      `json:"extraDomains"`
	MaxDomains               int                      `json:"maxDomains"`
	SubscriptionStatus       string                   `json:"subscriptionStatus,omitempty"`
	BillingInterval          string                   `json:"billingInterval,omitempty"`
	BillingCurrency          string                   `json:"billingCurrency,omitempty"`
	TrialEndsAt              *time.Time               `json:"trialEndsAt,omitempty"`
	CurrentPeriodStart       *time.Time               `json:"currentPeriodStart,omitempty"`
	CurrentPeriodEnd         *time.Time               `json:"currentPeriodEnd,omitempty"`
	CancelAtPeriodEnd        bool                     `json:"cancelAtPeriodEnd,omitempty"`
	TaxIDType                string                   `json:"taxIdType,omitempty"`
	TaxIDValue               string                   `json:"taxIdValue,omitempty"`
	BillingAddress           *WorkspaceBillingAddress `json:"billingAddress,omitempty"`
	PaymentMethodSummary     string                   `json:"paymentMethodSummary,omitempty"`
	PaymentFailedAt          *time.Time               `json:"paymentFailedAt,omitempty"`
	PausedAt                 *time.Time               `json:"pausedAt,omitempty"`
	PendingSubscription      string                   `json:"pendingSubscription,omitempty"`
	PendingBillingInterval   string                   `json:"pendingBillingInterval,omitempty"`
	PendingChangeEffectiveAt *time.Time               `json:"pendingChangeEffectiveAt,omitempty"`
	Domains                  []WorkspaceDomainItem    `json:"domains,omitempty"`
	Users                    []WorkspaceMemberItem    `json:"users"`
	CreatedAt                time.Time                `json:"createdAt"`
}

type WorkspaceAuditLogEntry struct {
	ID           int64          `json:"id"`
	CreatedAt    time.Time      `json:"createdAt"`
	CustomerID   int64          `json:"customerId"`
	CustomerName string         `json:"customerName,omitempty"`
	DomainHost   string         `json:"domainHost,omitempty"`
	ActorUserID  string         `json:"actorUserId,omitempty"`
	ActorEmail   string         `json:"actorEmail,omitempty"`
	ActorType    string         `json:"actorType"`
	Category     string         `json:"category"`
	Action       string         `json:"action"`
	Summary      string         `json:"summary"`
	TargetLabel  string         `json:"targetLabel,omitempty"`
	Changes      map[string]any `json:"changes,omitempty"`
}

func (a *App) fetchMyOrganizations(ctx context.Context) ([]WorkspaceOrganization, error) {
	q := url.Values{}
	q.Set("scope", "mine")
	raw, _, err := a.Client.DoBytes(ctx, client.RequestOptions{
		Method: http.MethodGet,
		Path:   "/v1/customers",
		Query:  q,
	})
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var list []WorkspaceOrganization
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("decode /v1/customers response: %w", err)
		}
		return list, nil
	}
	var wrapped struct {
		Customers []WorkspaceOrganization `json:"customers"`
	}
	if err := json.Unmarshal(trimmed, &wrapped); err != nil {
		return nil, fmt.Errorf("decode /v1/customers response: %w", err)
	}
	return wrapped.Customers, nil
}

func (a *App) ResolveOrgID(ctx context.Context, explicitOrg int64) (int64, error) {
	if explicitOrg > 0 {
		return explicitOrg, nil
	}
	if a.OrgOverride > 0 {
		return a.OrgOverride, nil
	}
	if prof, ok := a.Store.GetProfile(a.ProfileName); ok && prof.DefaultOrgID > 0 {
		return prof.DefaultOrgID, nil
	}
	orgs, err := a.fetchMyOrganizations(ctx)
	if err != nil {
		return 0, err
	}
	if len(orgs) == 0 {
		return 0, errors.New("your account is not a member of any active TowardsTrust organization yet; create one in https://towardstrust.io/en/console")
	}
	if len(orgs) == 1 {
		return orgs[0].ID, nil
	}
	var hints []string
	for _, o := range orgs {
		hints = append(hints, fmt.Sprintf("%d (%s)", o.ID, render.Sanitize(o.Name)))
	}
	return 0, fmt.Errorf("multiple organizations found (%s); specify '--org <id>' or set a default with 'tt orgs use <id>'", strings.Join(hints, ", "))
}

func (a *App) runOrgs(ctx context.Context, args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub := strings.ToLower(strings.TrimSpace(args[0]))
		switch sub {
		case "list", "ls":
			return a.runOrgsList(ctx, args[1:])
		case "get", "show", "inspect":
			return a.runOrgGet(ctx, args[1:])
		case "use", "switch", "default":
			return a.runOrgUse(ctx, args[1:])
		case "audit", "audit-logs":
			return a.runOrgAudit(ctx, args[1:])
		default:
			if _, pErr := strconv.ParseInt(sub, 10, 64); pErr == nil {
				return a.runOrgGet(ctx, args)
			}
			return usageErrorf("unknown orgs subcommand %q (expected list, get, use, or audit)", args[0])
		}
	}
	return a.runOrgsList(ctx, args)
}

func (a *App) runOrgsList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("orgs list", flag.ContinueOnError)
	if _, err := flagx.ParseInterspersed(fs, args); err != nil {
		if err == flagx.ErrHelp {
			w := a.Deps.Out
			p := a.Printer
			fmt.Fprintf(w, "%s\n  tt orgs [list | get [<id>] | use <id> | audit [<id>]]\n\n", p.Bold("USAGE"))
			fmt.Fprintln(w, "List and inspect the TowardsTrust organizations your account belongs to.")
			fmt.Fprintf(w, "\n%s\n", p.Bold("SUBCOMMANDS"))
			fmt.Fprintln(w, "  list              List your organizations (default)")
			fmt.Fprintln(w, "  get [<id>]        Inspect organization details, team members, and domains")
			fmt.Fprintln(w, "  use <id>          Set the default organization for your active CLI profile")
			fmt.Fprintln(w, "  audit [<id>]      View the immutable organization audit log")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}

	orgs, err := a.fetchMyOrganizations(ctx)
	if err != nil {
		return err
	}

	defaultOrgID := a.OrgOverride
	if defaultOrgID == 0 {
		if prof, ok := a.Store.GetProfile(a.ProfileName); ok {
			defaultOrgID = prof.DefaultOrgID
		}
	}
	if defaultOrgID == 0 && len(orgs) == 1 {
		defaultOrgID = orgs[0].ID
	}

	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{
			"defaultOrgId":  defaultOrgID,
			"organizations": orgs,
		})
	}
	if len(orgs) == 0 {
		fmt.Fprintln(a.Deps.Out, "No organizations found for your account.")
		return nil
	}

	rows := make([][]string, 0, len(orgs))
	for _, o := range orgs {
		mark := ""
		if o.ID == defaultOrgID {
			mark = a.Printer.Green("*")
		}
		status := o.SubscriptionStatus
		if status == "" {
			status = "active"
		}
		if o.PausedAt != nil {
			status = "paused"
		}
		domSummary := fmt.Sprintf("%d", len(o.Domains))
		if o.MaxDomains > 0 {
			domSummary = fmt.Sprintf("%d / %d", len(o.Domains), o.MaxDomains)
		}
		rows = append(rows, []string{
			mark,
			strconv.FormatInt(o.ID, 10),
			o.Name,
			strings.ToUpper(o.Subscription),
			a.Printer.StatusBadge(status),
			domSummary,
			strconv.Itoa(len(o.Users)),
		})
	}
	a.Printer.Table([]string{"", "ID", "Organization", "Plan", "Status", "Domains", "Members"}, rows)
	return nil
}

func (a *App) parseOptionalOrgArg(ctx context.Context, pos []string, flagOrg int64) (int64, error) {
	if len(pos) > 1 {
		return 0, usageErrorf("unexpected extra argument %q", pos[1])
	}
	if len(pos) == 1 {
		cid, err := strconv.ParseInt(strings.TrimSpace(pos[0]), 10, 64)
		if err != nil || cid <= 0 {
			return 0, usageErrorf("invalid organization ID %q", pos[0])
		}
		return cid, nil
	}
	return a.ResolveOrgID(ctx, flagOrg)
}

func (a *App) runOrgGet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("orgs get", flag.ContinueOnError)
	var orgFlag int64
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt orgs get [<orgId>]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	orgID, err := a.parseOptionalOrgArg(ctx, pos, orgFlag)
	if err != nil {
		return err
	}

	var resp struct {
		Customer WorkspaceOrganization `json:"customer"`
		Usage    *UsageSummaryItem     `json:"usage,omitempty"`
	}
	if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d", orgID), nil, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}

	c := resp.Customer
	status := c.SubscriptionStatus
	if status == "" {
		status = "active"
	}
	if c.PausedAt != nil {
		status = "paused"
	}
	cveStatus := "disabled"
	if c.SecurityCVEEnabled {
		cveStatus = "enabled"
	}

	a.Printer.Section(fmt.Sprintf("Organization #%d — %s", c.ID, c.Name))
	kvs := []render.KV{
		{Key: "Plan", Value: strings.ToUpper(c.Subscription)},
		{Key: "Status", Value: a.Printer.StatusBadge(status)},
		{Key: "Domains", Value: fmt.Sprintf("%d / %d", len(c.Domains), c.MaxDomains)},
		{Key: "CVE Detection", Value: cveStatus},
	}
	if c.CompanyURL != "" {
		kvs = append(kvs, render.KV{Key: "Website", Value: c.CompanyURL})
	}
	if c.BillingCurrency != "" {
		interval := c.BillingInterval
		if interval == "" {
			interval = "monthly"
		}
		kvs = append(kvs, render.KV{Key: "Billing", Value: fmt.Sprintf("%s (%s)", strings.ToUpper(c.BillingCurrency), interval)})
	}
	if !c.CreatedAt.IsZero() {
		kvs = append(kvs, render.KV{Key: "Created", Value: c.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC")})
	}
	a.Printer.KeyValues(kvs)

	if len(c.Domains) > 0 {
		a.Printer.Section("Configured Domains")
		dRows := make([][]string, 0, len(c.Domains))
		for _, d := range c.Domains {
			verBadge := a.Printer.Yellow("PENDING")
			if d.Verified {
				verBadge = a.Printer.Green("VERIFIED")
			}
			comp := strings.ToUpper(d.Config.Compliance)
			if comp == "" {
				comp = "EU"
			}
			dRows = append(dRows, []string{
				strconv.FormatInt(d.ID, 10),
				d.Hostname(),
				verBadge,
				comp,
			})
		}
		a.Printer.Table([]string{"ID", "Domain", "DNS", "Compliance"}, dRows)
	}

	if len(c.Users) > 0 {
		a.Printer.Section("Team Members")
		uRows := make([][]string, 0, len(c.Users))
		for _, m := range c.Users {
			var roles []string
			if m.IsOwner {
				roles = append(roles, "owner")
			}
			if m.IsFinance {
				roles = append(roles, "finance")
			}
			if m.IsViewer {
				roles = append(roles, "viewer")
			}
			label := m.Email
			if label == "" {
				label = m.UserID
			}
			name := strings.TrimSpace(m.FirstName + " " + m.LastName)
			if name != "" && m.Email != "" {
				label = fmt.Sprintf("%s <%s>", name, m.Email)
			}
			uRows = append(uRows, []string{
				label,
				strings.Join(roles, ", "),
				render.FormatTimePtr(m.LastActiveAt),
			})
		}
		a.Printer.Table([]string{"Member", "Roles", "Last Active"}, uRows)
	}
	return nil
}

func (a *App) runOrgUse(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("orgs use", flag.ContinueOnError)
	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt orgs use <orgId>\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) != 1 {
		return usageErrorf("usage: tt orgs use <orgId>")
	}
	orgID, pErr := strconv.ParseInt(strings.TrimSpace(pos[0]), 10, 64)
	if pErr != nil || orgID <= 0 {
		return usageErrorf("invalid organization ID %q", pos[0])
	}

	var resp struct {
		Customer WorkspaceOrganization `json:"customer"`
	}
	if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d", orgID), nil, &resp); err != nil {
		return fmt.Errorf("verify organization #%d access: %w", orgID, err)
	}

	a.Store.SetDefaultOrgID(a.ProfileName, orgID)
	if err := a.Store.Save(); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{
			"profile":          a.ProfileName,
			"defaultOrgId":     orgID,
			"organizationName": resp.Customer.Name,
		})
	}
	fmt.Fprintf(a.Deps.Out, "%s Default organization for profile %s set to %s (#%d).\n",
		a.Printer.Green("✓"),
		a.Printer.Bold(a.ProfileName),
		a.Printer.Bold(resp.Customer.Name),
		orgID,
	)
	return nil
}

func (a *App) runOrgAudit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("orgs audit", flag.ContinueOnError)
	var (
		orgFlag  int64
		category string
		search   string
		limit    int
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.StringVar(&category, "category", "", "Filter by category (organization, domain, security, billing, team)")
	fs.StringVar(&search, "q", "", "Search action, summary, or actor")
	fs.IntVar(&limit, "limit", 50, "Maximum entries to return (1..200)")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt orgs audit [<orgId>] [--category <cat>] [-q <query>] [--limit 50]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	orgID, err := a.parseOptionalOrgArg(ctx, pos, orgFlag)
	if err != nil {
		return err
	}

	q := url.Values{}
	if strings.TrimSpace(category) != "" {
		q.Set("category", strings.TrimSpace(category))
	}
	if strings.TrimSpace(search) != "" {
		q.Set("q", strings.TrimSpace(search))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}

	var resp struct {
		Total int                      `json:"total"`
		Logs  []WorkspaceAuditLogEntry `json:"logs"`
	}
	if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d/audit-logs", orgID), q, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}
	if len(resp.Logs) == 0 {
		fmt.Fprintf(a.Deps.Out, "No audit log entries matched for organization #%d.\n", orgID)
		return nil
	}

	fmt.Fprintf(a.Deps.Out, "%s (%d of %d)\n\n",
		a.Printer.Bold(fmt.Sprintf("Organization #%d Audit Trail", orgID)),
		len(resp.Logs),
		resp.Total,
	)
	rows := make([][]string, 0, len(resp.Logs))
	for _, l := range resp.Logs {
		actor := l.ActorEmail
		if actor == "" {
			actor = l.ActorUserID
		}
		if actor == "" {
			actor = l.ActorType
		}
		rows = append(rows, []string{
			l.CreatedAt.UTC().Format("2006-01-02 15:04:05"),
			l.Category,
			l.Action,
			render.Truncate(actor, 28),
			render.Truncate(l.Summary, 64),
		})
	}
	a.Printer.Table([]string{"Timestamp (UTC)", "Category", "Action", "Actor", "Summary"}, rows)
	return nil
}
