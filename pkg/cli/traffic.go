package cli

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/towardstrust/cli/pkg/flagx"
	"github.com/towardstrust/cli/pkg/render"
)

type WindowCounts struct {
	W1s  int64 `json:"1s"`
	W5s  int64 `json:"5s"`
	W1m  int64 `json:"1m"`
	W15m int64 `json:"15m"`
	W60m int64 `json:"60m"`
}

type EndpointThroughput struct {
	Total      WindowCounts `json:"total"`
	Identity   WindowCounts `json:"identity"`
	Prevent    WindowCounts `json:"prevent"`
	Telemetry  WindowCounts `json:"telemetry"`
	Assessment WindowCounts `json:"assessment"`
}

type OverviewBucketItem struct {
	Key      string  `json:"key"`
	Count    int64   `json:"count"`
	SharePct float64 `json:"sharePct"`
}

type OverviewCountryItem struct {
	Code     string  `json:"code"`
	Count    int64   `json:"count"`
	SharePct float64 `json:"sharePct"`
}

type OverviewCountriesBreakdown struct {
	Threshold                int                   `json:"threshold"`
	Total                    int64                 `json:"total"`
	Items                    []OverviewCountryItem `json:"items"`
	OtherAboveThresholdCount int64                 `json:"otherAboveThresholdCount"`
	BelowThresholdCount      int64                 `json:"belowThresholdCount"`
}

type OverviewTrafficSliceDrilldown struct {
	Total           int64                      `json:"total"`
	Reasons         []OverviewBucketItem       `json:"reasons"`
	Capture         []OverviewBucketItem       `json:"capture"`
	ConnectionTypes []OverviewBucketItem       `json:"connectionTypes"`
	ProxyTypes      []OverviewBucketItem       `json:"proxyTypes"`
	DeviceTypes     []OverviewBucketItem       `json:"deviceTypes"`
	OSFamilies      []OverviewBucketItem       `json:"osFamilies"`
	Transports      []OverviewBucketItem       `json:"transports"`
	Countries       OverviewCountriesBreakdown `json:"countries"`
}

type OverviewTrafficDrilldown struct {
	All        OverviewTrafficSliceDrilldown `json:"all"`
	Human      OverviewTrafficSliceDrilldown `json:"human"`
	Agentic    OverviewTrafficSliceDrilldown `json:"agentic"`
	Bot        OverviewTrafficSliceDrilldown `json:"bot"`
	Automation OverviewTrafficSliceDrilldown `json:"automation"`
	Fraud      OverviewTrafficSliceDrilldown `json:"fraud"`
	Exploit    OverviewTrafficSliceDrilldown `json:"exploit"`
}

type CustomerOverviewResponse struct {
	CustomerID    int64  `json:"customerId"`
	Window        string `json:"window"`
	FromDay       string `json:"fromDay"`
	ToDay         string `json:"toDay"`
	DomainID      int64  `json:"domainId,omitempty"`
	Domain        string `json:"domain,omitempty"`
	TotalRequests int64  `json:"totalRequests"`
	TrafficTypes  struct {
		Total      int64 `json:"total"`
		Human      int64 `json:"human"`
		Agentic    int64 `json:"agentic"`
		Bot        int64 `json:"bot"`
		Automation int64 `json:"automation"`
		Fraud      int64 `json:"fraud"`
		Exploit    int64 `json:"exploit"`
		Direct     int64 `json:"direct"`
		Proxy      int64 `json:"proxy"`
	} `json:"trafficTypes"`
	TrafficDrilldown *OverviewTrafficDrilldown `json:"trafficDrilldown,omitempty"`
	StaticVsDynamic struct {
		TotalPrevent  int64   `json:"totalPrevent"`
		TotalIdentity int64   `json:"totalIdentity"`
		Matched       int64   `json:"matched"`
		StaticOnly    int64   `json:"staticOnly"`
		IdentityOnly  int64   `json:"identityOnly"`
		Telemetry     int64   `json:"telemetry"`
		Assessments   int64   `json:"assessments"`
		MatchRatePct  float64 `json:"matchRatePct"`
	} `json:"staticVsDynamic"`
	BrowsersAndPosture struct {
		TotalBrowsers int64 `json:"totalBrowsers"`
		Browsers      []struct {
			Browser  string  `json:"browser"`
			Label    string  `json:"label"`
			Count    int64   `json:"count"`
			SharePct float64 `json:"sharePct"`
		} `json:"browsers"`
		Posture struct {
			Hardened int64 `json:"hardened"`
			Baseline int64 `json:"baseline"`
			Outdated int64 `json:"outdated"`
			Unknown  int64 `json:"unknown"`
		} `json:"posture"`
	} `json:"browsersAndPosture"`
	Bots struct {
		TotalBots   int64 `json:"totalBots"`
		Verified    int64 `json:"verified"`
		Unverified  int64 `json:"unverified"`
		Spoofed     int64 `json:"spoofed"`
		Agentic     int64 `json:"agentic"`
		TopFamilies []struct {
			Provider   string  `json:"provider"`
			Label      string  `json:"label"`
			Count      int64   `json:"count"`
			SharePct   float64 `json:"sharePct"`
			Verified   int64   `json:"verified"`
			Unverified int64   `json:"unverified"`
			Spoofed    int64   `json:"spoofed"`
			Agentic    int64   `json:"agentic"`
		} `json:"topFamilies"`
	} `json:"bots"`
	CVEsAndExploits struct {
		Enabled              bool  `json:"enabled"`
		Entitled             bool  `json:"entitled"`
		TotalMatchedRequests int64 `json:"totalMatchedRequests"`
		UniqueCVEs           int   `json:"uniqueCves"`
		Items                []struct {
			ID     string `json:"id"`
			Label  string `json:"label"`
			Attack string `json:"attack,omitempty"`
			Count  int64  `json:"count"`
		} `json:"items"`
	} `json:"cvesAndExploits"`
	Advertising struct {
		Spotted         bool  `json:"spotted"`
		TotalAdRequests int64 `json:"totalAdRequests"`
		Human           int64 `json:"human"`
		Bot             int64 `json:"bot"`
		Fraud           int64 `json:"fraud"`
		Networks        []struct {
			Network string `json:"network"`
			Label   string `json:"label"`
			Count   int64  `json:"count"`
		} `json:"networks"`
	} `json:"advertising"`
}

type WorkspaceHealthResponse struct {
	CustomerID    int64                         `json:"customerId"`
	Region        string                        `json:"region"`
	City          string                        `json:"city,omitempty"`
	GeneratedAt   string                        `json:"generatedAt"`
	Throughput    EndpointThroughput            `json:"throughput"`
	Domains       map[string]EndpointThroughput `json:"domains,omitempty"`
	DomainCatalog []string                      `json:"domainCatalog"`
	Regions       map[string]struct {
		Status     string                        `json:"status"`
		City       string                        `json:"city"`
		Throughput EndpointThroughput            `json:"throughput"`
		Domains    map[string]EndpointThroughput `json:"domains,omitempty"`
	} `json:"regions"`
}

func (a *App) runOverview(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("overview", flag.ContinueOnError)
	var (
		orgFlag int64
		window  string
		domain  string
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.StringVar(&window, "window", "7d", "Lookback window (24h, 7d, or 30d)")
	fs.StringVar(&window, "range", "7d", "Lookback window alias (24h, 7d, or 30d)")
	fs.StringVar(&domain, "domain", "", "Filter overview to a single domain hostname or ID")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			w := a.Deps.Out
			p := a.Printer
			fmt.Fprintf(w, "%s\n  tt overview [<domain>] [--window 24h|7d|30d] [--org <id>]\n\n", p.Bold("USAGE"))
			fmt.Fprintln(w, "Summarize visitor traffic, bot & AI agent activity, browser posture, CVE probes, and advertising quality.")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) > 1 {
		return usageErrorf("unexpected extra argument %q", pos[1])
	}
	if len(pos) == 1 && domain == "" {
		domain = pos[0]
	}

	var domID int64
	orgID := orgFlag
	if strings.TrimSpace(domain) != "" {
		resolvedDom, dErr := a.resolveUserDomain(ctx, domain)
		if dErr != nil {
			return dErr
		}
		domID = resolvedDom.ID
		if orgID == 0 {
			orgID = resolvedDom.CustomerID
		}
	}
	if orgID == 0 {
		var rErr error
		orgID, rErr = a.ResolveOrgID(ctx, 0)
		if rErr != nil {
			return rErr
		}
	}

	q := url.Values{}
	q.Set("window", strings.ToLower(strings.TrimSpace(window)))
	if domID > 0 {
		q.Set("domainId", strconv.FormatInt(domID, 10))
	}

	var resp CustomerOverviewResponse
	if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d/overview", orgID), q, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}

	scopeLabel := fmt.Sprintf("Organization #%d", resp.CustomerID)
	if resp.Domain != "" {
		scopeLabel = resp.Domain
	}
	a.Printer.Section(fmt.Sprintf("Traffic Overview — %s (%s: %s .. %s)", scopeLabel, resp.Window, resp.FromDay, resp.ToDay))
	a.Printer.KeyValues([]render.KV{
		{Key: "Total Requests", Value: render.FormatIntComma(resp.TotalRequests)},
		{Key: "Traffic Mix", Value: fmt.Sprintf("%s human · %s agentic · %s bot · %s automation · %s fraud · %s exploit",
			render.FormatIntComma(resp.TrafficTypes.Human),
			render.FormatIntComma(resp.TrafficTypes.Agentic),
			render.FormatIntComma(resp.TrafficTypes.Bot),
			render.FormatIntComma(resp.TrafficTypes.Automation),
			render.FormatIntComma(resp.TrafficTypes.Fraud),
			render.FormatIntComma(resp.TrafficTypes.Exploit),
		)},
		{Key: "Direct vs Proxy/VPN", Value: fmt.Sprintf("%s direct · %s proxy/VPN",
			render.FormatIntComma(resp.TrafficTypes.Direct),
			render.FormatIntComma(resp.TrafficTypes.Proxy),
		)},
		{Key: "Pipeline Stages", Value: fmt.Sprintf("prevent=%s · identity=%s · matched=%s (%.1f%%) · telemetry=%s · assessments=%s",
			render.FormatIntComma(resp.StaticVsDynamic.TotalPrevent),
			render.FormatIntComma(resp.StaticVsDynamic.TotalIdentity),
			render.FormatIntComma(resp.StaticVsDynamic.Matched),
			resp.StaticVsDynamic.MatchRatePct,
			render.FormatIntComma(resp.StaticVsDynamic.Telemetry),
			render.FormatIntComma(resp.StaticVsDynamic.Assessments),
		)},
		{Key: "Browser Posture", Value: fmt.Sprintf("hardened=%s · baseline=%s · outdated=%s",
			render.FormatIntComma(resp.BrowsersAndPosture.Posture.Hardened),
			render.FormatIntComma(resp.BrowsersAndPosture.Posture.Baseline),
			render.FormatIntComma(resp.BrowsersAndPosture.Posture.Outdated),
		)},
	})

	if len(resp.Bots.TopFamilies) > 0 {
		a.Printer.Section(fmt.Sprintf("Bot & AI Agent Ecosystem (%s total · %s verified · %s spoofed · %s agentic)",
			render.FormatIntComma(resp.Bots.TotalBots),
			render.FormatIntComma(resp.Bots.Verified),
			render.FormatIntComma(resp.Bots.Spoofed),
			render.FormatIntComma(resp.Bots.Agentic),
		))
		bRows := make([][]string, 0, len(resp.Bots.TopFamilies))
		for _, f := range resp.Bots.TopFamilies {
			label := f.Label
			if label == "" {
				label = f.Provider
			}
			bRows = append(bRows, []string{
				label,
				render.FormatIntComma(f.Count),
				fmt.Sprintf("%.1f%%", f.SharePct),
				render.FormatIntComma(f.Verified),
				render.FormatIntComma(f.Spoofed),
				render.FormatIntComma(f.Agentic),
			})
		}
		a.Printer.Table([]string{"Crawler Family", "Requests", "Share", "Verified", "Spoofed", "Agentic"}, bRows)
	}

	if resp.CVEsAndExploits.Enabled && len(resp.CVEsAndExploits.Items) > 0 {
		a.Printer.Section(fmt.Sprintf("CVE & Exploit Probes (%s matched across %d CVEs)",
			render.FormatIntComma(resp.CVEsAndExploits.TotalMatchedRequests),
			resp.CVEsAndExploits.UniqueCVEs,
		))
		cRows := make([][]string, 0, len(resp.CVEsAndExploits.Items))
		for _, it := range resp.CVEsAndExploits.Items {
			cRows = append(cRows, []string{
				it.ID,
				it.Attack,
				render.Truncate(it.Label, 48),
				render.FormatIntComma(it.Count),
			})
		}
		a.Printer.Table([]string{"CVE", "Attack", "Description", "Matches"}, cRows)
	}

	if resp.Advertising.Spotted && resp.Advertising.TotalAdRequests > 0 {
		a.Printer.Section(fmt.Sprintf("Advertising Click Traffic (%s total · %s human · %s bot · %s fraud)",
			render.FormatIntComma(resp.Advertising.TotalAdRequests),
			render.FormatIntComma(resp.Advertising.Human),
			render.FormatIntComma(resp.Advertising.Bot),
			render.FormatIntComma(resp.Advertising.Fraud),
		))
	}
	return nil
}

func (a *App) runWorkspaceHealth(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	var (
		orgFlag      int64
		domainFilter string
		watch        bool
		interval     time.Duration
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.StringVar(&domainFilter, "domain", "", "Filter throughput to a specific domain hostname")
	fs.BoolVar(&watch, "watch", false, "Continuously refresh live edge throughput")
	fs.BoolVar(&watch, "w", false, "Continuously refresh live edge throughput")
	fs.DurationVar(&interval, "interval", 2*time.Second, "Refresh interval when --watch is enabled")

	if _, err := flagx.ParseInterspersed(fs, args); err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt health [--org <id>] [--domain <host>] [--watch]\n\n", a.Printer.Bold("USAGE"))
			fmt.Fprintln(a.Deps.Out, "Display rolling 1s / 5s / 1m / 15m / 60m edge throughput across your organization's domains and PoPs.")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}

	orgID, err := a.ResolveOrgID(ctx, orgFlag)
	if err != nil {
		return err
	}

	renderOnce := func() error {
		var resp WorkspaceHealthResponse
		if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d/health", orgID), nil, &resp); err != nil {
			return err
		}
		if a.JSONOutput {
			return a.Printer.WriteJSON(resp)
		}

		tp := resp.Throughput
		title := fmt.Sprintf("Live Edge Throughput — Organization #%d", resp.CustomerID)
		if cleanDom := strings.ToLower(strings.TrimSpace(domainFilter)); cleanDom != "" {
			domTP, ok := resp.Domains[cleanDom]
			if !ok {
				return fmt.Errorf("domain %q not found in organization #%d catalog (%s)", cleanDom, orgID, render.Sanitize(strings.Join(resp.DomainCatalog, ", ")))
			}
			tp = domTP
			title = fmt.Sprintf("Live Edge Throughput — %s", cleanDom)
		}

		fmt.Fprintf(a.Deps.Out, "%s  PoP: %s\n\n", a.Printer.Bold(title), a.Printer.Cyan(resp.Region))
		stageRows := [][]string{
			{"Total", render.FormatIntComma(tp.Total.W1s), render.FormatIntComma(tp.Total.W5s), render.FormatIntComma(tp.Total.W1m), render.FormatIntComma(tp.Total.W15m), render.FormatIntComma(tp.Total.W60m)},
			{"/prevent", render.FormatIntComma(tp.Prevent.W1s), render.FormatIntComma(tp.Prevent.W5s), render.FormatIntComma(tp.Prevent.W1m), render.FormatIntComma(tp.Prevent.W15m), render.FormatIntComma(tp.Prevent.W60m)},
			{"/identity", render.FormatIntComma(tp.Identity.W1s), render.FormatIntComma(tp.Identity.W5s), render.FormatIntComma(tp.Identity.W1m), render.FormatIntComma(tp.Identity.W15m), render.FormatIntComma(tp.Identity.W60m)},
			{"/telemetry", render.FormatIntComma(tp.Telemetry.W1s), render.FormatIntComma(tp.Telemetry.W5s), render.FormatIntComma(tp.Telemetry.W1m), render.FormatIntComma(tp.Telemetry.W15m), render.FormatIntComma(tp.Telemetry.W60m)},
			{"/assessment", render.FormatIntComma(tp.Assessment.W1s), render.FormatIntComma(tp.Assessment.W5s), render.FormatIntComma(tp.Assessment.W1m), render.FormatIntComma(tp.Assessment.W15m), render.FormatIntComma(tp.Assessment.W60m)},
		}
		a.Printer.Table([]string{"Endpoint", "1s", "5s", "1m", "15m", "60m"}, stageRows)

		if domainFilter == "" && len(resp.Domains) > 0 {
			a.Printer.Section("Domains by 60m Volume")
			hosts := make([]string, 0, len(resp.Domains))
			for h := range resp.Domains {
				hosts = append(hosts, h)
			}
			slices.SortFunc(hosts, func(aHost, bHost string) int {
				diff := resp.Domains[bHost].Total.W60m - resp.Domains[aHost].Total.W60m
				if diff != 0 {
					if diff < 0 {
						return -1
					}
					return 1
				}
				return strings.Compare(aHost, bHost)
			})
			dRows := make([][]string, 0, len(hosts))
			for _, h := range hosts {
				dtp := resp.Domains[h]
				dRows = append(dRows, []string{
					h,
					render.FormatIntComma(dtp.Total.W1s),
					render.FormatIntComma(dtp.Total.W1m),
					render.FormatIntComma(dtp.Total.W15m),
					render.FormatIntComma(dtp.Total.W60m),
				})
			}
			a.Printer.Table([]string{"Domain", "1s", "1m", "15m", "60m"}, dRows)
		}
		return nil
	}

	if watch && !a.JSONOutput {
		return RunWatchLoop(ctx, a.Deps.Out, render.IsTerminalWriter(a.Deps.Out), interval, renderOnce)
	}
	return renderOnce()
}

type DomainIdentityRecord struct {
	ID            uint64 `json:"id"`
	CorrelationID string `json:"correlationId,omitempty"`
	TS            int64  `json:"ts"`
	Domain        string `json:"domain"`
	Plan          string `json:"plan"`
	Consent       string `json:"consent,omitempty"`
	Locked        bool   `json:"locked"`
	Data          *struct {
		Traffic string `json:"traffic,omitempty"`
		Conn    *struct {
			IP      string `json:"ip,omitempty"`
			Country string `json:"country,omitempty"`
			Type    string `json:"type,omitempty"`
		} `json:"conn,omitempty"`
		Dev *struct {
			Browser string `json:"browser,omitempty"`
			OS      string `json:"os,omitempty"`
		} `json:"dev,omitempty"`
		Bot *struct {
			ID       string `json:"id,omitempty"`
			Provider string `json:"provider,omitempty"`
			Spoofed  bool   `json:"spoofed,omitempty"`
		} `json:"bot,omitempty"`
		Risk struct {
			Score      int      `json:"score"`
			Confidence int      `json:"confidence"`
			Reasons    []string `json:"reasons,omitempty"`
		} `json:"risk"`
	} `json:"data,omitempty"`
}

type DomainAssessmentRecord struct {
	ID             uint64 `json:"id"`
	IdentityID     uint64 `json:"identityId,omitempty"`
	Scope          string `json:"scope"`
	Action         string `json:"action,omitempty"`
	CorrelationID  string `json:"correlationId,omitempty"`
	TS             int64  `json:"ts"`
	Domain         string `json:"domain"`
	CreditsUsed    int64  `json:"creditsUsed"`
	Locked         bool   `json:"locked"`
	Result         *struct {
		Verdict string `json:"verdict,omitempty"`
		Score   int    `json:"score"`
	} `json:"result,omitempty"`
}

type DomainSecurityRecord struct {
	ID            uint64   `json:"id"`
	TS            int64    `json:"ts"`
	Domain        string   `json:"domain"`
	CorrelationID string   `json:"correlationId,omitempty"`
	CountryCode   string   `json:"countryCode,omitempty"`
	RequestMethod string   `json:"requestMethod"`
	RequestURI    string   `json:"requestUri"`
	IPAddress     string   `json:"ipAddress,omitempty"`
	CVEs          []string `json:"cves"`
	Attacks       []string `json:"attacks,omitempty"`
}

func (a *App) runDomainRequests(ctx context.Context, args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub := strings.ToLower(strings.TrimSpace(args[0]))
		switch sub {
		case "list", "ls":
			return a.runDomainRequestsList(ctx, args[1:])
		case "get", "detail", "inspect", "show":
			return a.runDomainRequestGet(ctx, args[1:])
		}
	}
	return a.runDomainRequestsList(ctx, args)
}

func (a *App) runDomainRequestsList(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("requests", flag.ContinueOnError)
	var (
		domain   string
		reqType  string
		day      string
		limit    int
		follow   bool
		interval time.Duration
	)
	fs.StringVar(&domain, "domain", "", "Target domain hostname or ID")
	fs.StringVar(&reqType, "type", "identities", "Record stream to query (identities, assessments, or security)")
	fs.StringVar(&day, "day", "", "UTC day filter (YYYY-MM-DD; defaults to today)")
	fs.IntVar(&limit, "limit", 25, "Maximum rows to display (1..200)")
	fs.BoolVar(&follow, "follow", false, "Live-tail incoming domain requests")
	fs.BoolVar(&follow, "f", false, "Live-tail incoming domain requests")
	fs.DurationVar(&interval, "interval", 3*time.Second, "Poll interval when --follow is enabled")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			w := a.Deps.Out
			p := a.Printer
			fmt.Fprintf(w, "%s\n  tt requests [<domain>] [--type identities|assessments|security] [--day YYYY-MM-DD] [--limit 25] [--follow]\n  tt requests get <domain> <requestId> [--type identity|assessment]\n\n", p.Bold("USAGE"))
			fmt.Fprintln(w, "Inspect and live-tail visitor identities, risk assessments, and CVE security events on your domain.")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) > 1 {
		return usageErrorf("unexpected extra argument %q", pos[1])
	}
	if len(pos) == 1 && domain == "" {
		domain = pos[0]
	}

	var dom WorkspaceDomainItem
	if strings.TrimSpace(domain) != "" {
		var dErr error
		dom, dErr = a.resolveUserDomain(ctx, domain)
		if dErr != nil {
			return dErr
		}
	} else {
		orgID, oErr := a.ResolveOrgID(ctx, 0)
		if oErr != nil {
			return oErr
		}
		doms, fErr := a.fetchUserDomains(ctx, orgID)
		if fErr != nil {
			return fErr
		}
		if len(doms) == 0 {
			return fmt.Errorf("organization #%d has no configured domains yet", orgID)
		}
		if len(doms) > 1 {
			var hosts []string
			for _, d := range doms {
				hosts = append(hosts, d.Hostname())
			}
			return usageErrorf("multiple domains found (%s); specify 'tt requests <domain>'", strings.Join(hosts, ", "))
		}
		dom = doms[0]
	}

	streamKind := strings.ToLower(strings.TrimSpace(reqType))
	switch streamKind {
	case "identities", "identity":
		streamKind = "identities"
	case "assessments", "assessment":
		streamKind = "assessments"
	case "security", "cve", "cves":
		streamKind = "security"
	default:
		return usageErrorf("invalid --type %q (expected identities, assessments, or security)", reqType)
	}

	if limit <= 0 || limit > 200 {
		limit = 25
	}

	buildQuery := func(live bool) url.Values {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(limit))
		if live {
			q.Set("day", time.Now().UTC().Format("2006-01-02"))
		} else if strings.TrimSpace(day) != "" {
			q.Set("day", strings.TrimSpace(day))
		}
		return q
	}

	endpointPath := "/v1/domains/" + url.PathEscape(dom.Hostname()) + "/" + streamKind

	if follow && streamKind == "identities" {
		return a.followDomainIdentities(ctx, dom.Hostname(), endpointPath, buildQuery, interval)
	}

	switch streamKind {
	case "identities":
		var resp struct {
			Domain       string                 `json:"domain"`
			Day          string                 `json:"day"`
			Count        int                    `json:"count"`
			Subscription string                 `json:"subscription"`
			Items        []DomainIdentityRecord `json:"items"`
		}
		if err := a.Client.GetJSON(ctx, endpointPath, buildQuery(false), &resp); err != nil {
			return err
		}
		if a.JSONOutput {
			return a.Printer.WriteJSON(resp)
		}
		fmt.Fprintf(a.Deps.Out, "%s — %s (%d identities on %s)\n\n",
			a.Printer.Bold(dom.Hostname()),
			render.Sanitize(strings.ToUpper(resp.Subscription)),
			len(resp.Items),
			render.Sanitize(resp.Day),
		)
		if len(resp.Items) == 0 {
			fmt.Fprintln(a.Deps.Out, "No identity requests recorded for this window.")
			return nil
		}
		rows := make([][]string, 0, len(resp.Items))
		for _, it := range resp.Items {
			rows = append(rows, a.formatDomainIdentityRow(it))
		}
		a.Printer.Table([]string{"Time", "ID", "Traffic", "Risk", "Country", "IP / Bot", "Client", "Correlation"}, rows)
		return nil

	case "assessments":
		var resp struct {
			Domain string                   `json:"domain"`
			Day    string                   `json:"day"`
			Count  int                      `json:"count"`
			Items  []DomainAssessmentRecord `json:"items"`
		}
		if err := a.Client.GetJSON(ctx, endpointPath, buildQuery(false), &resp); err != nil {
			return err
		}
		if a.JSONOutput {
			return a.Printer.WriteJSON(resp)
		}
		fmt.Fprintf(a.Deps.Out, "%s (%d assessments on %s)\n\n", a.Printer.Bold(dom.Hostname()), len(resp.Items), render.Sanitize(resp.Day))
		if len(resp.Items) == 0 {
			fmt.Fprintln(a.Deps.Out, "No assessment requests recorded for this window.")
			return nil
		}
		rows := make([][]string, 0, len(resp.Items))
		for _, it := range resp.Items {
			verdict := "-"
			scoreStr := "-"
			if it.Result != nil {
				verdict = a.Printer.StatusBadge(it.Result.Verdict)
				s := it.Result.Score
				scoreStr = a.Printer.RiskScoreBadge(&s)
			} else if it.Locked {
				verdict = a.Printer.Dim("LOCKED")
			}
			rows = append(rows, []string{
				render.FormatEpochMillisShort(it.TS),
				strconv.FormatUint(it.ID, 10),
				it.Scope,
				it.Action,
				verdict,
				scoreStr,
				render.Truncate(it.CorrelationID, 24),
			})
		}
		a.Printer.Table([]string{"Time", "ID", "Scope", "Action", "Verdict", "Score", "Correlation"}, rows)
		return nil

	default: // security
		var resp struct {
			Domain string                 `json:"domain"`
			Day    string                 `json:"day"`
			Count  int                    `json:"count"`
			Items  []DomainSecurityRecord `json:"items"`
		}
		if err := a.Client.GetJSON(ctx, endpointPath, buildQuery(false), &resp); err != nil {
			return err
		}
		if a.JSONOutput {
			return a.Printer.WriteJSON(resp)
		}
		fmt.Fprintf(a.Deps.Out, "%s (%d CVE / exploit matches on %s)\n\n", a.Printer.Bold(dom.Hostname()), len(resp.Items), render.Sanitize(resp.Day))
		if len(resp.Items) == 0 {
			fmt.Fprintln(a.Deps.Out, "No CVE security events recorded for this window.")
			return nil
		}
		rows := make([][]string, 0, len(resp.Items))
		for _, it := range resp.Items {
			rows = append(rows, []string{
				render.FormatEpochMillisShort(it.TS),
				strconv.FormatUint(it.ID, 10),
				it.CountryCode,
				it.IPAddress,
				it.RequestMethod + " " + render.Truncate(it.RequestURI, 32),
				strings.Join(it.CVEs, ","),
			})
		}
		a.Printer.Table([]string{"Time", "ID", "CC", "IP", "Request", "CVEs"}, rows)
		return nil
	}
}

func (a *App) formatDomainIdentityRow(it DomainIdentityRecord) []string {
	if it.Locked || it.Data == nil {
		return []string{
			render.FormatEpochMillisShort(it.TS),
			strconv.FormatUint(it.ID, 10),
			a.Printer.Dim("locked"),
			a.Printer.Dim("-"),
			"-",
			"-",
			"-",
			render.Truncate(it.CorrelationID, 22),
		}
	}
	traffic := it.Data.Traffic
	if traffic == "" {
		traffic = "human"
	}
	score := it.Data.Risk.Score
	cc := "-"
	actor := "-"
	if it.Data.Conn != nil {
		if it.Data.Conn.Country != "" {
			cc = it.Data.Conn.Country
		}
		if it.Data.Conn.IP != "" {
			actor = it.Data.Conn.IP
		}
	}
	if it.Data.Bot != nil && it.Data.Bot.ID != "" {
		actor = it.Data.Bot.ID
		if it.Data.Bot.Spoofed {
			actor += " (spoofed)"
		}
	}
	clientStr := "-"
	if it.Data.Dev != nil {
		clientStr = strings.TrimSpace(it.Data.Dev.Browser + " " + it.Data.Dev.OS)
		if clientStr == "" {
			clientStr = "-"
		}
	}
	return []string{
		render.FormatEpochMillisShort(it.TS),
		strconv.FormatUint(it.ID, 10),
		traffic,
		a.Printer.RiskScoreBadge(&score),
		cc,
		render.Truncate(actor, 24),
		render.Truncate(clientStr, 22),
		render.Truncate(it.CorrelationID, 22),
	}
}

func (a *App) followDomainIdentities(ctx context.Context, host, endpointPath string, buildQuery func(live bool) url.Values, interval time.Duration) error {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	seen := make(map[uint64]struct{})
	first := true
	if !a.JSONOutput {
		fmt.Fprintf(a.Deps.ErrOut, "Live-tailing %s (Ctrl+C to stop)...\n", render.Sanitize(host))
	}
	for {
		var resp struct {
			Items []DomainIdentityRecord `json:"items"`
		}
		if err := a.Client.GetJSON(ctx, endpointPath, buildQuery(true), &resp); err != nil {
			return err
		}
		if len(seen) > 10000 {
			pruned := make(map[uint64]struct{}, len(resp.Items)*2)
			for _, cur := range resp.Items {
				if _, already := seen[cur.ID]; already {
					pruned[cur.ID] = struct{}{}
				}
			}
			seen = pruned
		}
		for i := len(resp.Items) - 1; i >= 0; i-- {
			it := resp.Items[i]
			if _, ok := seen[it.ID]; ok {
				continue
			}
			seen[it.ID] = struct{}{}
			if first && len(resp.Items)-1-i > 10 {
				continue
			}
			if a.JSONOutput {
				_ = a.Printer.WriteJSON(it)
			} else {
				row := a.formatDomainIdentityRow(it)
				fmt.Fprintln(a.Deps.Out, strings.Join(row, "  "))
			}
		}
		first = false
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func (a *App) runDomainRequestGet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("requests get", flag.ContinueOnError)
	var reqType string
	fs.StringVar(&reqType, "type", "identity", "Record type (identity or assessment)")

	pos, err := flagx.ParseInterspersed(fs, args)
	if err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt requests get <domain> <requestId> [--type identity|assessment]\n", a.Printer.Bold("USAGE"))
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}
	if len(pos) != 2 {
		return usageErrorf("usage: tt requests get <domain> <requestId> [--type identity|assessment]")
	}

	dom, err := a.resolveUserDomain(ctx, pos[0])
	if err != nil {
		return err
	}
	reqID, pErr := strconv.ParseUint(strings.TrimSpace(pos[1]), 10, 64)
	if pErr != nil || reqID == 0 {
		return usageErrorf("invalid numeric requestId %q", pos[1])
	}

	subPath := "identities"
	switch strings.ToLower(strings.TrimSpace(reqType)) {
	case "identity", "identities":
		subPath = "identities"
	case "assessment", "assessments":
		subPath = "assessments"
	default:
		return usageErrorf("invalid --type %q (expected identity or assessment)", reqType)
	}

	var payload map[string]any
	path := fmt.Sprintf("/v1/domains/%s/%s/%d", url.PathEscape(dom.Hostname()), subPath, reqID)
	if err := a.Client.GetJSON(ctx, path, nil, &payload); err != nil {
		return err
	}
	return a.Printer.WriteJSON(payload)
}
