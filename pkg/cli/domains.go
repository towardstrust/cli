package cli

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/towardstrust/cli/pkg/flagx"
	"github.com/towardstrust/cli/pkg/render"
)

type DomainHealthCheckItem struct {
	Key        string     `json:"key"`
	Status     string     `json:"status"`
	LastSeenAt *time.Time `json:"lastSeenAt,omitempty"`
	Reason     string     `json:"reason,omitempty"`
}

type DomainHealthSummary struct {
	Overall      string                  `json:"overall"`
	ActiveCount  int                     `json:"activeCount"`
	TotalChecks  int                     `json:"totalChecks"`
	Checks       []DomainHealthCheckItem `json:"checks,omitempty"`
	CheckedAt    *time.Time              `json:"checkedAt,omitempty"`
	DNSVerified  bool                    `json:"dnsVerified,omitempty"`
	LastPrevent  *time.Time              `json:"lastPreventAt,omitempty"`
	LastIdentity *time.Time              `json:"lastIdentityAt,omitempty"`
}

func (a *App) runDomains(ctx context.Context, args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub := strings.ToLower(strings.TrimSpace(args[0]))
		switch sub {
		case "list", "ls":
			return a.runDomainsList(ctx, args[1:])
		case "get", "show", "inspect":
			return a.runDomainGet(ctx, args[1:])
		case "add", "create":
			return a.runDomainAdd(ctx, args[1:])
		case "health", "verify", "check":
			return a.runDomainHealth(ctx, args[1:])
		case "delete", "remove", "rm":
			return a.runDomainDelete(ctx, args[1:])
		default:
			if strings.Contains(sub, ".") {
				return a.runDomainGet(ctx, args)
			}
			return usageErrorf("unknown domains subcommand %q (expected list, get, add, verify, or delete)", args[0])
		}
	}
	return a.runDomainsList(ctx, args)
}

func (a *App) fetchUserDomains(ctx context.Context, filterOrgID int64) ([]WorkspaceDomainItem, error) {
	var resp struct {
		Domains []WorkspaceDomainItem `json:"domains"`
	}
	if err := a.Client.GetJSON(ctx, "/v1/domains", nil, &resp); err != nil {
		return nil, err
	}
	if filterOrgID <= 0 {
		return resp.Domains, nil
	}
	filtered := make([]WorkspaceDomainItem, 0, len(resp.Domains))
	for _, d := range resp.Domains {
		if d.CustomerID == filterOrgID {
			filtered = append(filtered, d)
		}
	}
	return filtered, nil
}

func (a *App) resolveUserDomain(ctx context.Context, hostOrID string) (WorkspaceDomainItem, error) {
	target := strings.ToLower(strings.TrimSpace(hostOrID))
	if target == "" {
		return WorkspaceDomainItem{}, usageErrorf("domain hostname or ID is required")
	}
	domains, err := a.fetchUserDomains(ctx, 0)
	if err != nil {
		return WorkspaceDomainItem{}, err
	}
	for _, d := range domains {
		if strconv.FormatInt(d.ID, 10) == target || strings.EqualFold(d.Hostname(), target) {
			return d, nil
		}
	}
	// Also allow bare domain match against token.<bare>
	for _, d := range domains {
		if strings.EqualFold(d.Hostname(), "token."+target) {
			return d, nil
		}
	}
	return WorkspaceDomainItem{}, fmt.Errorf("domain %q not found in your accessible organizations", hostOrID)
}

func (a *App) runDomainsList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("domains list", flag.ContinueOnError)
	var (
		orgFlag int64
		query   string
	)
	fs.Int64Var(&orgFlag, "org", 0, "Filter to a specific organization ID")
	fs.StringVar(&query, "q", "", "Filter domains by hostname substring")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			w := a.Deps.Out
			p := a.Printer
			fmt.Fprintf(w, "%s\n  tt domains [list | get <domain> | add <host> | verify <domain> | delete <domain>]\n\n", p.Bold("USAGE"))
			fmt.Fprintln(w, "Manage and inspect TowardsTrust domains across your organizations.")
			fmt.Fprintf(w, "\n%s\n", p.Bold("SUBCOMMANDS"))
			fmt.Fprintln(w, "  list                   List configured domains (default)")
			fmt.Fprintln(w, "  get <domain>           Inspect domain settings, DNS verification, and integration health")
			fmt.Fprintln(w, "  add <host>             Add a domain (e.g. token.example.com) and print Anycast DNS records")
			fmt.Fprintln(w, "  verify <domain>        Check Anycast DNS and /prevent + /identity integration status")
			fmt.Fprintln(w, "  delete <domain>        Remove a domain (Owner + step-up 2FA)")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) > 0 {
		return usageErrorf("unexpected argument %q", pos[0])
	}

	effectiveOrg := orgFlag
	if effectiveOrg == 0 && a.OrgOverride > 0 {
		effectiveOrg = a.OrgOverride
	}
	domains, err := a.fetchUserDomains(ctx, effectiveOrg)
	if err != nil {
		return err
	}

	needle := strings.ToLower(strings.TrimSpace(query))
	if needle != "" {
		filtered := make([]WorkspaceDomainItem, 0, len(domains))
		for _, d := range domains {
			if strings.Contains(strings.ToLower(d.Hostname()), needle) {
				filtered = append(filtered, d)
			}
		}
		domains = filtered
	}

	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{
			"count":   len(domains),
			"domains": domains,
		})
	}
	if len(domains) == 0 {
		fmt.Fprintln(a.Deps.Out, "No domains configured. Add one with 'tt domains add token.example.com'.")
		return nil
	}

	rows := make([][]string, 0, len(domains))
	for _, d := range domains {
		dnsBadge := a.Printer.Yellow("PENDING")
		if d.Verified {
			dnsBadge = a.Printer.Green("VERIFIED")
		}
		comp := strings.ToUpper(d.Config.Compliance)
		if comp == "" {
			comp = "EU"
		}
		cve := "off"
		if d.Config.SecurityCVEEnabled {
			cve = "on"
		}
		rows = append(rows, []string{
			strconv.FormatInt(d.ID, 10),
			d.Hostname(),
			strconv.FormatInt(d.CustomerID, 10),
			dnsBadge,
			comp,
			cve,
		})
	}
	a.Printer.Table([]string{"ID", "Domain", "Org ID", "DNS", "Compliance", "CVE"}, rows)
	return nil
}

func (a *App) runDomainGet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("domains get", flag.ContinueOnError)
	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt domains get <domain-or-id>\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) != 1 {
		return usageErrorf("usage: tt domains get <domain-or-id>")
	}

	dom, err := a.resolveUserDomain(ctx, pos[0])
	if err != nil {
		return err
	}

	var healthResp struct {
		DomainID int64          `json:"domainId"`
		Domain   string         `json:"domain"`
		Verified bool           `json:"verified"`
		Health   map[string]any `json:"health"`
	}
	_ = a.Client.GetJSON(ctx, "/v1/domains/"+url.PathEscape(dom.Hostname())+"/health", nil, &healthResp)

	if a.JSONOutput {
		return a.Printer.WriteJSON(map[string]any{
			"domain": dom,
			"health": healthResp.Health,
		})
	}

	dnsBadge := a.Printer.Yellow("PENDING")
	if dom.Verified || healthResp.Verified {
		dnsBadge = a.Printer.Green("VERIFIED")
	}
	comp := strings.ToUpper(dom.Config.Compliance)
	if comp == "" {
		comp = "EU"
	}
	a.Printer.Section(fmt.Sprintf("Domain — %s", dom.Hostname()))
	kvs := []render.KV{
		{Key: "Domain ID", Value: strconv.FormatInt(dom.ID, 10)},
		{Key: "Organization ID", Value: strconv.FormatInt(dom.CustomerID, 10)},
		{Key: "Anycast DNS", Value: dnsBadge},
		{Key: "Compliance Area", Value: comp},
	}
	if dom.Config.Output != "" {
		kvs = append(kvs, render.KV{Key: "Output Mode", Value: dom.Config.Output})
	}
	if len(dom.Config.Options) > 0 {
		kvs = append(kvs, render.KV{Key: "Options", Value: strings.Join(dom.Config.Options, ", ")})
	}
	a.Printer.KeyValues(kvs)

	a.renderDomainHealthMap(healthResp.Health)
	return nil
}

func (a *App) renderDomainHealthMap(health map[string]any) {
	if len(health) == 0 {
		return
	}
	a.Printer.Section("Integration Health")
	var kvs []render.KV
	if overall, ok := health["overall"].(string); ok && overall != "" {
		kvs = append(kvs, render.KV{Key: "Overall", Value: a.Printer.StatusBadge(overall)})
	}
	if active, okA := health["activeCount"].(float64); okA {
		if total, okT := health["totalChecks"].(float64); okT && total > 0 {
			kvs = append(kvs, render.KV{Key: "Active Checks", Value: fmt.Sprintf("%d / %d", int(active), int(total))})
		}
	}
	if len(kvs) > 0 {
		a.Printer.KeyValues(kvs)
	}
	if rawChecks, ok := health["checks"].([]any); ok && len(rawChecks) > 0 {
		rows := make([][]string, 0, len(rawChecks))
		for _, item := range rawChecks {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			key, _ := m["key"].(string)
			if label, okL := m["label"].(string); okL && label != "" {
				key = label
			}
			st, _ := m["status"].(string)
			lastSeen, _ := m["lastSeenAt"].(string)
			if lastSeen == "" {
				lastSeen = "-"
			}
			reason, _ := m["reason"].(string)
			rows = append(rows, []string{
				key,
				a.Printer.StatusBadge(st),
				lastSeen,
				render.Truncate(reason, 56),
			})
		}
		if len(rows) > 0 {
			fmt.Fprintln(a.Deps.Out)
			a.Printer.Table([]string{"Check", "Status", "Last Seen", "Detail"}, rows)
		}
	}
}

func (a *App) runDomainHealth(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("domains verify", flag.ContinueOnError)
	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt domains verify <domain-or-id>\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) != 1 {
		return usageErrorf("usage: tt domains verify <domain-or-id>")
	}

	dom, err := a.resolveUserDomain(ctx, pos[0])
	if err != nil {
		return err
	}

	var resp map[string]any
	if err := a.Client.PostJSON(ctx, "/v1/domains/"+url.PathEscape(dom.Hostname())+"/health", nil, map[string]any{}, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}

	verified := dom.Verified
	if dMap, ok := resp["domain"].(map[string]any); ok {
		if v, okV := dMap["verified"].(bool); okV {
			verified = v
		}
	}
	badge := a.Printer.Yellow("PENDING")
	if verified {
		badge = a.Printer.Green("VERIFIED")
	}
	fmt.Fprintf(a.Deps.Out, "%s  Anycast DNS: %s\n", a.Printer.Bold(dom.Hostname()), badge)
	if hMap, ok := resp["health"].(map[string]any); ok {
		a.renderDomainHealthMap(hMap)
	}
	return nil
}

func (a *App) runDomainAdd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("domains add", flag.ContinueOnError)
	var (
		orgFlag    int64
		compliance string
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.StringVar(&compliance, "compliance", "eu", "Compliance data-residency region (e.g. eu, us)")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt domains add <host> [--org <id>] [--compliance eu|us]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) != 1 {
		return usageErrorf("usage: tt domains add <host> [--org <id>]")
	}
	host := strings.ToLower(strings.TrimSpace(pos[0]))
	orgID, err := a.ResolveOrgID(ctx, orgFlag)
	if err != nil {
		return err
	}

	body := map[string]any{
		"domain":     host,
		"compliance": strings.ToLower(strings.TrimSpace(compliance)),
	}
	var resp struct {
		Domain          WorkspaceDomainItem `json:"domain"`
		DNSInstructions map[string]any      `json:"dnsInstructions"`
	}
	if err := a.Client.PostJSON(ctx, fmt.Sprintf("/v1/customers/%d/domains", orgID), nil, body, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}
	fmt.Fprintf(a.Deps.Out, "%s Added domain %s (ID #%d) to organization #%d.\n",
		a.Printer.Green("✓"),
		a.Printer.Bold(resp.Domain.Hostname()),
		resp.Domain.ID,
		orgID,
	)
	if records, ok := resp.DNSInstructions["records"].([]any); ok && len(records) > 0 {
		a.Printer.Section("Required Anycast DNS Records")
		rows := make([][]string, 0, len(records))
		for _, rec := range records {
			if m, okM := rec.(map[string]any); okM {
				rType, _ := m["type"].(string)
				rName, _ := m["name"].(string)
				rVal, _ := m["value"].(string)
				rows = append(rows, []string{rType, rName, rVal})
			}
		}
		if len(rows) > 0 {
			a.Printer.Table([]string{"Type", "Name", "Value"}, rows)
		}
	}
	return nil
}

func (a *App) runDomainDelete(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("domains delete", flag.ContinueOnError)
	var yes bool
	fs.BoolVar(&yes, "yes", false, "Skip interactive confirmation prompt")
	fs.BoolVar(&yes, "y", false, "Skip interactive confirmation prompt")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt domains delete <domain-or-id> [--yes]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) != 1 {
		return usageErrorf("usage: tt domains delete <domain-or-id> [--yes]")
	}
	dom, err := a.resolveUserDomain(ctx, pos[0])
	if err != nil {
		return err
	}

	ok, err := a.ConfirmDestructiveAction(fmt.Sprintf("Permanently remove domain %q (#%d)?", dom.Hostname(), dom.ID), yes)
	if err != nil {
		return err
	}
	if !ok {
		fmt.Fprintln(a.Deps.ErrOut, "Cancelled.")
		return nil
	}

	var resp map[string]any
	if err := a.Client.DeleteJSON(ctx, "/v1/domains/"+url.PathEscape(dom.Hostname()), nil, nil, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}
	fmt.Fprintf(a.Deps.Out, "%s Deleted domain %s (#%d).\n", a.Printer.Green("✓"), a.Printer.Bold(dom.Hostname()), dom.ID)
	return nil
}
