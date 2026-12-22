package render

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

type Printer struct {
	Out     io.Writer
	Err     io.Writer
	JSON    bool
	NoColor bool
}

func NewPrinter(out, errOut io.Writer, jsonMode, forceNoColor bool) *Printer {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	noColor := forceNoColor ||
		jsonMode ||
		os.Getenv("NO_COLOR") != "" ||
		strings.EqualFold(os.Getenv("TERM"), "dumb") ||
		!IsTerminalWriter(out)
	return &Printer{
		Out:     out,
		Err:     errOut,
		JSON:    jsonMode,
		NoColor: noColor,
	}
}

func IsTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func IsTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func (p *Printer) WriteJSON(v any) error {
	enc := json.NewEncoder(p.Out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func isTrustedSGRCode(code string) bool {
	switch code {
	case "0", "1", "2", "31", "32", "33", "34", "36":
		return true
	default:
		return false
	}
}

func sanitizeTerminalInternal(s string, keepTrustedSGR bool, allowNewline bool) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			if i+1 >= len(s) {
				i++
				continue
			}
			switch s[i+1] {
			case '[': // 7-bit CSI
				j := i + 2
				for j < len(s) && s[j] >= 0x20 && s[j] <= 0x3F {
					j++
				}
				if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7E {
					if keepTrustedSGR && s[j] == 'm' && isTrustedSGRCode(s[i+2:j]) {
						b.WriteString(s[i : j+1])
					}
					i = j + 1
					continue
				}
				i = j
				continue
			case ']', 'P', 'X', '^', '_': // 7-bit OSC, DCS, SOS, PM, APC
				isOSC := s[i+1] == ']'
				j := i + 2
				for j < len(s) {
					if isOSC && s[j] == '\x07' {
						j++
						break
					}
					if s[j] == '\x1b' && j+1 < len(s) && s[j+1] == '\\' {
						j += 2
						break
					}
					if s[j] == 0xc2 && j+1 < len(s) && s[j+1] == 0x9c {
						j += 2
						break
					}
					j++
				}
				i = j
				continue
			default:
				if s[i+1] >= 0x20 && s[i+1] <= 0x7E {
					j := i + 1
					for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2F {
						j++
					}
					if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7E {
						j++
					}
					i = j
					continue
				}
				i++
				continue
			}
		}

		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			b.WriteRune('\uFFFD')
			i++
			continue
		}
		if r == 0x9B { // 8-bit C1 CSI
			j := i + width
			for j < len(s) && s[j] >= 0x20 && s[j] <= 0x3F {
				j++
			}
			if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7E {
				j++
			}
			i = j
			continue
		}
		if r == 0x9D || r == 0x90 || r == 0x98 || r == 0x9E || r == 0x9F { // 8-bit C1 OSC/DCS/SOS/PM/APC
			isOSC := r == 0x9D
			j := i + width
			for j < len(s) {
				if isOSC && s[j] == '\x07' {
					j++
					break
				}
				if s[j] == '\x1b' && j+1 < len(s) && s[j+1] == '\\' {
					j += 2
					break
				}
				if s[j] == 0xc2 && j+1 < len(s) && s[j+1] == 0x9c {
					j += 2
					break
				}
				j++
			}
			i = j
			continue
		}
		if r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			i += width
			continue
		}
		if r < 0x20 {
			if allowNewline {
				switch r {
				case '\n':
					b.WriteByte('\n')
				case '\r':
					if i+1 >= len(s) || s[i+1] != '\n' {
						b.WriteByte(' ')
					}
				case '\t':
					b.WriteString("  ")
				}
			} else if r == '\n' || r == '\r' || r == '\t' {
				b.WriteByte(' ')
			}
			i += width
			continue
		}
		b.WriteRune(r)
		i += width
	}
	return b.String()
}

func Sanitize(s string) string {
	return sanitizeTerminalInternal(s, false, false)
}

func SanitizeMultiline(s string) string {
	return sanitizeTerminalInternal(s, false, true)
}

func (p *Printer) sanitizeCell(s string) string {
	keepSGR := p != nil && !p.NoColor
	out := sanitizeTerminalInternal(s, keepSGR, false)
	if keepSGR && strings.Contains(out, "\x1b[") && !strings.HasSuffix(out, "\x1b[0m") {
		lastOpen := strings.LastIndex(out, "\x1b[")
		lastReset := strings.LastIndex(out, "\x1b[0m")
		if lastOpen > lastReset {
			out += "\x1b[0m"
		}
	}
	return out
}

func (p *Printer) Colorize(code, text string) string {
	clean := Sanitize(text)
	if p == nil || p.NoColor || clean == "" || !isTrustedSGRCode(code) {
		return clean
	}
	return "\x1b[" + code + "m" + clean + "\x1b[0m"
}

func (p *Printer) Bold(s string) string   { return p.Colorize("1", s) }
func (p *Printer) Dim(s string) string    { return p.Colorize("2", s) }
func (p *Printer) Green(s string) string  { return p.Colorize("32", s) }
func (p *Printer) Yellow(s string) string { return p.Colorize("33", s) }
func (p *Printer) Red(s string) string    { return p.Colorize("31", s) }
func (p *Printer) Cyan(s string) string   { return p.Colorize("36", s) }
func (p *Printer) Blue(s string) string   { return p.Colorize("34", s) }

func (p *Printer) StatusBadge(raw string) string {
	upper := strings.ToUpper(strings.TrimSpace(Sanitize(raw)))
	switch upper {
	case "UP", "GREEN", "HEALTHY", "SUCCEEDED", "PAID", "VERIFIED", "ACTIVE", "BENIGN", "TRUSTED", "ALLOW", "OK":
		return p.Green(upper)
	case "DEGRADED", "ORANGE", "WARNING", "RUNNING", "PARTIAL", "SUSPICIOUS", "CHALLENGE", "TRIALING", "OPEN", "DRAFT", "PENDING":
		return p.Yellow(upper)
	case "DOWN", "RED", "CRITICAL", "FAILED", "MALICIOUS", "BLOCK", "PAUSED", "PAST_DUE", "UNCOLLECTIBLE", "VOID", "DELETED", "REVOKED":
		return p.Red(upper)
	case "":
		return p.Dim("-")
	default:
		return upper
	}
}

func (p *Printer) RiskScoreBadge(score *int) string {
	if score == nil {
		return p.Dim("-")
	}
	s := *score
	label := fmt.Sprintf("%d", s)
	switch {
	case s >= 70:
		return p.Red(label)
	case s >= 35:
		return p.Yellow(label)
	default:
		return p.Green(label)
	}
}

func (p *Printer) BoolBadge(v bool, trueLabel, falseLabel string) string {
	if v {
		return p.Red(trueLabel)
	}
	if falseLabel == "" {
		return p.Dim("-")
	}
	return p.Dim(falseLabel)
}

func (p *Printer) Section(title string) {
	fmt.Fprintf(p.Out, "\n%s\n", p.Bold(title))
}

type KV struct {
	Key   string
	Value string
}

func (p *Printer) KeyValues(rows []KV) {
	sanitized := make([]KV, len(rows))
	maxKey := 0
	for i, r := range rows {
		k := Sanitize(r.Key)
		v := p.sanitizeCell(r.Value)
		sanitized[i] = KV{Key: k, Value: v}
		w := VisibleWidth(k)
		if w > maxKey {
			maxKey = w
		}
	}
	for _, r := range sanitized {
		pad := maxKey - VisibleWidth(r.Key)
		val := r.Value
		if strings.TrimSpace(StripANSI(val)) == "" {
			val = p.Dim("-")
		}
		fmt.Fprintf(p.Out, "  %s%s  %s\n", p.Dim(r.Key+":"), strings.Repeat(" ", max(pad, 0)), val)
	}
}

func (p *Printer) Table(headers []string, rows [][]string) {
	if len(headers) == 0 {
		return
	}
	cleanHeaders := make([]string, len(headers))
	widths := make([]int, len(headers))
	for i, h := range headers {
		cleanHeaders[i] = Sanitize(h)
		widths[i] = VisibleWidth(cleanHeaders[i])
	}
	cleanRows := make([][]string, len(rows))
	for rIdx, row := range rows {
		cRow := make([]string, len(row))
		for i := 0; i < len(row); i++ {
			cRow[i] = p.sanitizeCell(row[i])
			if i < len(cleanHeaders) {
				if w := VisibleWidth(cRow[i]); w > widths[i] {
					widths[i] = w
				}
			}
		}
		cleanRows[rIdx] = cRow
	}

	var hdr strings.Builder
	for i, h := range cleanHeaders {
		if i > 0 {
			hdr.WriteString("  ")
		}
		cell := p.Bold(strings.ToUpper(h))
		hdr.WriteString(cell)
		if i < len(cleanHeaders)-1 {
			pad := widths[i] - VisibleWidth(h)
			if pad > 0 {
				hdr.WriteString(strings.Repeat(" ", pad))
			}
		}
	}
	fmt.Fprintln(p.Out, hdr.String())

	for _, row := range cleanRows {
		var line strings.Builder
		for i := 0; i < len(cleanHeaders); i++ {
			if i > 0 {
				line.WriteString("  ")
			}
			val := ""
			if i < len(row) {
				val = row[i]
			}
			line.WriteString(val)
			if i < len(cleanHeaders)-1 {
				pad := widths[i] - VisibleWidth(val)
				if pad > 0 {
					line.WriteString(strings.Repeat(" ", pad))
				}
			}
		}
		fmt.Fprintln(p.Out, line.String())
	}
}

func StripANSI(s string) string {
	return sanitizeTerminalInternal(s, false, true)
}

func VisibleWidth(s string) int {
	return utf8.RuneCountInString(StripANSI(s))
}

func Truncate(s string, maxRunes int) string {
	clean := strings.TrimSpace(Sanitize(s))
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(clean)
	if len(runes) <= maxRunes {
		return clean
	}
	if maxRunes <= 1 {
		return "…"
	}
	return string(runes[:maxRunes-1]) + "…"
}

func FormatBytes(b int64) string {
	if b < 0 {
		return "-"
	}
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	units := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	val := float64(b)
	unitIdx := -1
	for val >= 1024 && unitIdx < len(units)-1 {
		val /= 1024
		unitIdx++
	}
	if val >= 100 {
		return fmt.Sprintf("%.0f %s", val, units[unitIdx])
	}
	if val >= 10 {
		return fmt.Sprintf("%.1f %s", val, units[unitIdx])
	}
	return fmt.Sprintf("%.2f %s", val, units[unitIdx])
}

func FormatBytesDecimalGB(b int64) string {
	if b <= 0 {
		return "0.00 GB"
	}
	tb := float64(b) / 1e12
	if tb >= 1.0 {
		return fmt.Sprintf("%.2f TB", tb)
	}
	gb := float64(b) / 1e9
	if gb >= 10 {
		return fmt.Sprintf("%.1f GB", gb)
	}
	return fmt.Sprintf("%.3f GB", gb)
}

func FormatEUR(v float64) string {
	sign := ""
	if v < 0 {
		sign = "-"
		v = math.Abs(v)
	}
	if v > 0 && v < 0.01 {
		return fmt.Sprintf("%s€%.4f", sign, v)
	}
	return fmt.Sprintf("%s€%.2f", sign, v)
}

// FormatCurrencyMinor formats minor-unit currency amounts (e.g. Stripe cents or zero-decimal JPY/KRW)
// across all 18 TowardsTrust supported billing currencies.
func FormatCurrencyMinor(minor int64, currency string) string {
	code := strings.ToUpper(strings.TrimSpace(currency))
	if code == "" {
		code = "EUR"
	}
	sign := ""
	absMinor := minor
	if absMinor < 0 {
		sign = "-"
		absMinor = -absMinor
	}

	isZeroDecimal := code == "JPY" || code == "KRW"
	symbol := currencySymbol(code)

	if isZeroDecimal {
		if symbol != "" {
			return fmt.Sprintf("%s%s%s", sign, symbol, FormatIntComma(absMinor))
		}
		return fmt.Sprintf("%s%s %s", sign, FormatIntComma(absMinor), code)
	}
	whole := absMinor / 100
	frac := absMinor % 100
	if symbol != "" {
		return fmt.Sprintf("%s%s%s.%02d", sign, symbol, FormatIntComma(whole), frac)
	}
	return fmt.Sprintf("%s%s.%02d %s", sign, FormatIntComma(whole), frac, code)
}

func currencySymbol(code string) string {
	switch code {
	case "EUR":
		return "€"
	case "USD":
		return "$"
	case "GBP":
		return "£"
	case "JPY":
		return "¥"
	case "KRW":
		return "₩"
	case "ILS":
		return "₪"
	case "AUD":
		return "A$"
	case "CAD":
		return "CA$"
	case "NZD":
		return "NZ$"
	case "HKD":
		return "HK$"
	case "SGD":
		return "S$"
	case "TWD":
		return "NT$"
	default:
		// CHF, DKK, SEK, NOK, AED, SAR render cleanly with ISO code
		return ""
	}
}

func FormatEpochMillis(ms int64) string {
	if ms <= 0 {
		return "-"
	}
	t := time.UnixMilli(ms).UTC()
	return t.Format("2006-01-02 15:04:05 UTC")
}

func FormatEpochMillisShort(ms int64) string {
	if ms <= 0 {
		return "-"
	}
	t := time.UnixMilli(ms).UTC()
	now := time.Now().UTC()
	if t.Year() == now.Year() && t.YearDay() == now.YearDay() {
		return t.Format("15:04:05")
	}
	return t.Format("01-02 15:04:05")
}

func FormatTimePtr(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func FormatRelativeAge(t time.Time, now time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := now.Sub(t)
	if d < 0 {
		d = -d
		if d < time.Minute {
			return fmt.Sprintf("in %ds", int(d.Seconds()))
		}
		if d < time.Hour {
			return fmt.Sprintf("in %dm", int(d.Minutes()))
		}
		return fmt.Sprintf("in %dh", int(d.Hours()))
	}
	switch {
	case d < time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func FormatIntComma(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var out []byte
	rem := len(s) % 3
	if rem > 0 {
		out = append(out, s[:rem]...)
		if len(s) > rem {
			out = append(out, ',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		out = append(out, s[i:i+3]...)
		if i+3 < len(s) {
			out = append(out, ',')
		}
	}
	if neg {
		return "-" + string(out)
	}
	return string(out)
}
