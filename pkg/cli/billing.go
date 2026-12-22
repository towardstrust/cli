package cli

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/towardstrust/cli/pkg/flagx"
	"github.com/towardstrust/cli/pkg/render"
)

type DomainUsageItem struct {
	DomainID           int64  `json:"domainId"`
	Domain             string `json:"domain"`
	IdentityRequests   int64  `json:"identityRequests"`
	PreventRequests    int64  `json:"preventQuotaRequests,omitempty"`
	AssessmentRequests int64  `json:"assessmentRequests"`
}

type UsageSummaryItem struct {
	CustomerID         int64             `json:"customerId"`
	Period             string            `json:"period"`
	Subscription       string            `json:"subscription"`
	ExtraDomains       int               `json:"extraDomains"`
	MaxDomains         int               `json:"maxDomains"`
	BaseQuota          int64             `json:"quota"`
	PostTrialQuota     int64             `json:"postTrialQuota,omitempty"`
	IsTrialing         bool              `json:"isTrialing,omitempty"`
	TrialRequestsUsed  int64             `json:"trialRequestsUsed,omitempty"`
	ExtraCredits       int64             `json:"extraCredits"`
	EffectiveQuota     int64             `json:"effectiveQuota"`
	IdentityRequests   int64             `json:"identityRequests"`
	IdentityOverQuota  int64             `json:"identityOverQuota"`
	PreventQuotaReqs   int64             `json:"preventQuotaRequests,omitempty"`
	PreventOverQuota   int64             `json:"preventOverQuota,omitempty"`
	AssessmentRequests int64             `json:"assessmentRequests"`
	AssessmentOver     int64             `json:"assessmentOverQuota"`
	RollupCredits      int64             `json:"rollupCredits,omitempty"`
	TelemetryRequests  int64             `json:"telemetryRequests,omitempty"`
	RemainingQuota     int64             `json:"remainingQuota"`
	PlanExpired        bool              `json:"planExpired"`
	SubscriptionPaused bool              `json:"subscriptionPaused,omitempty"`
	Domains            []DomainUsageItem `json:"domains,omitempty"`
}

func (u UsageSummaryItem) CreditsUsed() int64 {
	if u.EffectiveQuota > 0 && u.EffectiveQuota >= u.RemainingQuota {
		used := u.EffectiveQuota - u.RemainingQuota
		if used > 0 {
			return used
		}
	}
	return u.IdentityRequests + u.PreventQuotaReqs + u.AssessmentRequests + u.RollupCredits
}

type UsageBucketItem struct {
	Bucket             string `json:"bucket"`
	CreditsUsed        int64  `json:"creditsUsed"`
	TotalRequests      int64  `json:"totalRequests"`
	IdentityRequests   int64  `json:"identityRequests"`
	PreventQuotaReqs   int64  `json:"preventQuotaRequests,omitempty"`
	AssessmentRequests int64  `json:"assessmentRequests"`
}

type UsageSeriesResponse struct {
	Granularity string            `json:"granularity"`
	Timezone    string            `json:"timezone"`
	From        string            `json:"from"`
	To          string            `json:"to"`
	CreditsUsed int64             `json:"creditsUsed"`
	Buckets     []UsageBucketItem `json:"buckets"`
}

type InvoiceItem struct {
	ID            int64      `json:"id"`
	InvoiceNumber string     `json:"invoiceNumber"`
	Period        string     `json:"period,omitempty"`
	Description   string     `json:"description"`
	Currency      string     `json:"currency"`
	SubtotalCents int64      `json:"subtotalCents,omitempty"`
	DiscountCents int64      `json:"discountCents,omitempty"`
	TaxCents      int64      `json:"taxCents,omitempty"`
	TaxLabel      string     `json:"taxLabel,omitempty"`
	ReverseCharge bool       `json:"reverseCharge,omitempty"`
	AmountCents   int64      `json:"amountCents"`
	Status        string     `json:"status"`
	PaymentState  string     `json:"paymentState,omitempty"`
	DueDate       *time.Time `json:"dueDate,omitempty"`
	InvoicePDFURL string     `json:"invoicePdfUrl,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
}

func (a *App) runUsage(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("usage", flag.ContinueOnError)
	var (
		orgFlag     int64
		period      string
		domain      string
		granularity string
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.StringVar(&period, "period", "", "Billing month in YYYY-MM format (default: current month)")
	fs.StringVar(&domain, "domain", "", "Filter time-series breakdown to a specific domain")
	fs.StringVar(&granularity, "granularity", "", "Include time-series buckets (hour, day, or month)")

	if _, err := flagx.ParseInterspersed(fs, args); err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt usage [--org <id>] [--period YYYY-MM] [--granularity day|hour|month] [--domain <host>]\n\n", a.Printer.Bold("USAGE"))
			fmt.Fprintln(a.Deps.Out, "Inspect monthly request quota consumption, extra credit balances, and time-series usage (Finance / Owner).")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}

	orgID, err := a.ResolveOrgID(ctx, orgFlag)
	if err != nil {
		return err
	}

	q := url.Values{}
	if strings.TrimSpace(period) != "" {
		q.Set("period", strings.TrimSpace(period))
	}
	if strings.TrimSpace(domain) != "" {
		q.Set("domain", strings.TrimSpace(domain))
	}
	if strings.TrimSpace(granularity) != "" {
		q.Set("granularity", strings.TrimSpace(granularity))
	}

	var resp struct {
		Usage  UsageSummaryItem     `json:"usage"`
		Series *UsageSeriesResponse `json:"series,omitempty"`
	}
	if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d/usage", orgID), q, &resp); err != nil {
		return err
	}
	if a.JSONOutput {
		return a.Printer.WriteJSON(resp)
	}

	u := resp.Usage
	used := u.CreditsUsed()
	pctStr := "-"
	if u.EffectiveQuota > 0 {
		pct := float64(used) * 100.0 / float64(u.EffectiveQuota)
		pctStr = fmt.Sprintf("%.1f%%", pct)
	}
	stateBadge := a.Printer.Green("WITHIN QUOTA")
	if u.SubscriptionPaused {
		stateBadge = a.Printer.Red("PAUSED")
	} else if u.PlanExpired {
		stateBadge = a.Printer.Yellow("QUOTA EXCEEDED")
	} else if u.IsTrialing {
		stateBadge = a.Printer.Yellow("FREE TRIAL")
	}

	a.Printer.Section(fmt.Sprintf("Quota & Credit Usage — Organization #%d (%s)", orgID, u.Period))
	a.Printer.KeyValues([]render.KV{
		{Key: "Plan", Value: strings.ToUpper(u.Subscription)},
		{Key: "Quota Status", Value: stateBadge},
		{Key: "Included Quota", Value: render.FormatIntComma(u.BaseQuota)},
		{Key: "Extra Credits", Value: render.FormatIntComma(u.ExtraCredits)},
		{Key: "Effective Quota", Value: render.FormatIntComma(u.EffectiveQuota)},
		{Key: "Used / Remaining", Value: fmt.Sprintf("%s used (%s) · %s remaining",
			render.FormatIntComma(used),
			pctStr,
			render.FormatIntComma(u.RemainingQuota),
		)},
		{Key: "By Endpoint", Value: fmt.Sprintf("identity=%s · prevent=%s · assessment=%s · telemetry=%s",
			render.FormatIntComma(u.IdentityRequests),
			render.FormatIntComma(u.PreventQuotaReqs),
			render.FormatIntComma(u.AssessmentRequests),
			render.FormatIntComma(u.TelemetryRequests),
		)},
	})

	if resp.Series != nil && len(resp.Series.Buckets) > 0 {
		a.Printer.Section(fmt.Sprintf("Usage Series (%s · %s .. %s)", resp.Series.Granularity, resp.Series.From, resp.Series.To))
		rows := make([][]string, 0, len(resp.Series.Buckets))
		for _, b := range resp.Series.Buckets {
			rows = append(rows, []string{
				b.Bucket,
				render.FormatIntComma(b.CreditsUsed),
				render.FormatIntComma(b.IdentityRequests),
				render.FormatIntComma(b.PreventQuotaReqs),
				render.FormatIntComma(b.AssessmentRequests),
			})
		}
		a.Printer.Table([]string{"Bucket", "Credits Used", "Identity", "Prevent", "Assessment"}, rows)
	}
	return nil
}

func (a *App) runBilling(ctx context.Context, args []string) error {
	sub := "summary"
	subArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cand := strings.ToLower(strings.TrimSpace(args[0]))
		switch cand {
		case "summary", "status", "overview":
			sub = "summary"
			subArgs = args[1:]
		case "invoices", "history", "list":
			sub = "invoices"
			subArgs = args[1:]
		default:
			return usageErrorf("unknown billing subcommand %q (expected summary or invoices)", args[0])
		}
	}

	fs := flag.NewFlagSet("billing", flag.ContinueOnError)
	var (
		orgFlag int64
		limit   int
	)
	fs.Int64Var(&orgFlag, "org", 0, "Organization ID")
	fs.IntVar(&limit, "limit", 25, "Maximum invoices to display")

	if _, err := flagx.ParseInterspersed(fs, subArgs); err != nil {
		if err == flagx.ErrHelp {
			w := a.Deps.Out
			p := a.Printer
			fmt.Fprintf(w, "%s\n  tt billing [summary | invoices] [--org <id>] [--limit 25]\n\n", p.Bold("USAGE"))
			fmt.Fprintln(w, "Inspect subscription plan, payment method summary, and invoice history (Finance / Owner).")
			fmt.Fprintln(w, "To change plans, pay open invoices, or update payment methods, open Console Billing in your browser.")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}

	orgID, err := a.ResolveOrgID(ctx, orgFlag)
	if err != nil {
		return err
	}

	if sub == "invoices" {
		var invResp struct {
			Invoices []InvoiceItem `json:"invoices"`
		}
		if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d/invoices", orgID), nil, &invResp); err != nil {
			return err
		}
		if limit > 0 && len(invResp.Invoices) > limit {
			invResp.Invoices = invResp.Invoices[:limit]
		}
		if a.JSONOutput {
			return a.Printer.WriteJSON(invResp)
		}
		a.renderInvoicesTable(orgID, invResp.Invoices)
		return nil
	}

	var resp struct {
		Customer WorkspaceOrganization `json:"customer"`
		Usage    *UsageSummaryItem     `json:"usage,omitempty"`
		Invoices []InvoiceItem         `json:"invoices,omitempty"`
	}
	if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d", orgID), nil, &resp); err != nil {
		return err
	}
	if resp.Usage == nil && len(resp.Invoices) == 0 && resp.Customer.PaymentMethodSummary == "" && resp.Customer.BillingCurrency == "" {
		// Verify billing permission explicitly via /invoices so View-only users receive a clear 403 error.
		var invProbe struct {
			Invoices []InvoiceItem `json:"invoices"`
		}
		if err := a.Client.GetJSON(ctx, fmt.Sprintf("/v1/customers/%d/invoices", orgID), nil, &invProbe); err != nil {
			return err
		}
		resp.Invoices = invProbe.Invoices
	}

	if limit > 0 && len(resp.Invoices) > limit {
		resp.Invoices = resp.Invoices[:limit]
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
	interval := c.BillingInterval
	if interval == "" {
		interval = "-"
	}
	curr := strings.ToUpper(c.BillingCurrency)
	if curr == "" {
		curr = "EUR"
	}
	pm := c.PaymentMethodSummary
	if pm == "" {
		pm = "None on file"
	}

	a.Printer.Section(fmt.Sprintf("Billing Summary — %s (#%d)", c.Name, c.ID))
	kvs := []render.KV{
		{Key: "Subscription Plan", Value: strings.ToUpper(c.Subscription)},
		{Key: "Status", Value: a.Printer.StatusBadge(status)},
		{Key: "Billing Interval", Value: interval},
		{Key: "Currency", Value: curr},
		{Key: "Payment Method", Value: pm},
	}
	if c.CurrentPeriodEnd != nil {
		label := "Current Period Ends"
		if c.CancelAtPeriodEnd {
			label = "Cancels At Period End"
		}
		kvs = append(kvs, render.KV{Key: label, Value: render.FormatTimePtr(c.CurrentPeriodEnd)})
	}
	if c.TrialEndsAt != nil {
		kvs = append(kvs, render.KV{Key: "Trial Ends", Value: render.FormatTimePtr(c.TrialEndsAt)})
	}
	if c.TaxIDValue != "" {
		taxStr := c.TaxIDValue
		if c.TaxIDType != "" {
			taxStr = fmt.Sprintf("%s (%s)", c.TaxIDValue, c.TaxIDType)
		}
		kvs = append(kvs, render.KV{Key: "Tax ID", Value: taxStr})
	}
	if resp.Usage != nil {
		kvs = append(kvs, render.KV{
			Key: "Current Quota (" + resp.Usage.Period + ")",
			Value: fmt.Sprintf("%s / %s used (%s remaining)",
				render.FormatIntComma(resp.Usage.CreditsUsed()),
				render.FormatIntComma(resp.Usage.EffectiveQuota),
				render.FormatIntComma(resp.Usage.RemainingQuota),
			),
		})
	}
	kvs = append(kvs, render.KV{Key: "Manage Billing", Value: "https://towardstrust.io/en/console/settings?tab=billing"})
	a.Printer.KeyValues(kvs)

	a.renderInvoicesTable(orgID, resp.Invoices)
	return nil
}

func (a *App) renderInvoicesTable(orgID int64, invoices []InvoiceItem) {
	a.Printer.Section(fmt.Sprintf("Billing History & Invoices (%d)", len(invoices)))
	if len(invoices) == 0 {
		fmt.Fprintf(a.Deps.Out, "  No invoices issued yet for organization #%d.\n", orgID)
		return
	}
	rows := make([][]string, 0, len(invoices))
	for _, inv := range invoices {
		num := inv.InvoiceNumber
		if num == "" {
			num = fmt.Sprintf("#%d", inv.ID)
		}
		taxNote := "-"
		if inv.ReverseCharge {
			taxNote = "reverse-charge"
		} else if inv.TaxCents > 0 {
			taxNote = render.FormatCurrencyMinor(inv.TaxCents, inv.Currency)
		}
		rows = append(rows, []string{
			inv.CreatedAt.UTC().Format("2006-01-02"),
			num,
			a.Printer.StatusBadge(inv.Status),
			render.FormatCurrencyMinor(inv.AmountCents, inv.Currency),
			taxNote,
			render.Truncate(inv.Description, 44),
		})
	}
	a.Printer.Table([]string{"Date", "Invoice", "Status", "Amount", "Tax", "Description"}, rows)
}
