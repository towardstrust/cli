package cli

import (
	"context"
	"flag"
	"fmt"
	"slices"
	"time"

	"github.com/towardstrust/cli/pkg/flagx"
	"github.com/towardstrust/cli/pkg/render"
)

type PublicStatusResponse struct {
	Region  string `json:"region"`
	Regions map[string]struct {
		Status   string     `json:"status"`
		City     string     `json:"city"`
		Location [2]float64 `json:"location"`
		Services struct {
			Token struct {
				Instances int    `json:"instances"`
				Status    string `json:"status"`
			} `json:"token"`
			Stream       *struct{ Status string } `json:"stream,omitempty"`
			StreamWorker *struct{ Status string } `json:"streamWorker,omitempty"`
			Tags         *struct{ Status string } `json:"tags,omitempty"`
			Data         *struct{ Status string } `json:"data,omitempty"`
		} `json:"services"`
	} `json:"regions"`
}

func (a *App) runStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	var (
		watch    bool
		interval time.Duration
	)
	fs.BoolVar(&watch, "watch", false, "Continuously refresh public edge status")
	fs.BoolVar(&watch, "w", false, "Continuously refresh public edge status")
	fs.DurationVar(&interval, "interval", 5*time.Second, "Refresh interval when --watch is enabled")

	if _, err := flagx.ParseInterspersed(fs, args); err != nil {
		if err == flagx.ErrHelp {
			fmt.Fprintf(a.Deps.Out, "%s\n  tt status [--watch] [--interval 5s]\n\n", a.Printer.Bold("USAGE"))
			fmt.Fprintln(a.Deps.Out, "Fetch public edge PoP availability from /v1/status (no authentication required).")
			return flagx.ErrHelp
		}
		return usageErrorf("%v", err)
	}

	renderOnce := func() error {
		var resp PublicStatusResponse
		if err := a.Client.GetPublicJSON(ctx, "/v1/status", nil, &resp); err != nil {
			return err
		}
		if a.JSONOutput {
			return a.Printer.WriteJSON(resp)
		}
		fmt.Fprintf(a.Deps.Out, "%s  connected PoP: %s\n\n",
			a.Printer.Bold("TowardsTrust Edge Status"),
			a.Printer.Cyan(resp.Region),
		)

		regionKeys := make([]string, 0, len(resp.Regions))
		for k := range resp.Regions {
			regionKeys = append(regionKeys, k)
		}
		slices.Sort(regionKeys)

		rows := make([][]string, 0, len(regionKeys))
		for _, reg := range regionKeys {
			r := resp.Regions[reg]
			compStatus := func(c *struct{ Status string }) string {
				if c == nil {
					return a.Printer.Dim("-")
				}
				return a.Printer.StatusBadge(c.Status)
			}
			regLabel := reg
			if reg == resp.Region {
				regLabel = reg + " *"
			}
			rows = append(rows, []string{
				regLabel,
				r.City,
				a.Printer.StatusBadge(r.Status),
				fmt.Sprintf("%s (%d)", a.Printer.StatusBadge(r.Services.Token.Status), r.Services.Token.Instances),
				compStatus(r.Services.Stream),
				compStatus(r.Services.StreamWorker),
				compStatus(r.Services.Tags),
				compStatus(r.Services.Data),
			})
		}
		a.Printer.Table([]string{"Region", "City", "Overall", "Token", "Stream", "Worker", "Tags", "Data"}, rows)
		return nil
	}

	if watch && !a.JSONOutput {
		return RunWatchLoop(ctx, a.Deps.Out, render.IsTerminalWriter(a.Deps.Out), interval, renderOnce)
	}
	return renderOnce()
}
