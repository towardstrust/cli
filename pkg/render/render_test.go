package render

import (
	"bytes"
	"strings"
	"testing"
)

func TestSanitize_StripsEscapeAndControlSequences(t *testing.T) {
	payload := "Mozilla/5.0 \x1b]52;c;ZWNobw==\x07\x1b[2J\x1b[31mSpoof\x1b[0m\r\n\t\x08\x7f\u009b2J\u009d52;c;YWJj\u009c\u0085Bot"
	got := Sanitize(payload)

	if strings.ContainsAny(got, "\x1b\x07\x08\x7f\r\n\t") {
		t.Fatalf("expected all C0/DEL/ESC bytes stripped or normalized, got %q", got)
	}
	for _, r := range got {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			t.Fatalf("found forbidden control rune U+%04X in %q", r, got)
		}
	}
	if !strings.Contains(got, "Mozilla/5.0") || !strings.Contains(got, "Spoof") || !strings.Contains(got, "Bot") {
		t.Fatalf("expected printable text preserved, got %q", got)
	}
	if strings.Contains(got, "ZWNobw==") || strings.Contains(got, "YWJj") {
		t.Fatalf("expected OSC-52 clipboard payload stripped, got %q", got)
	}
}

func TestPrinter_PreservesTrustedSGRWhileStrippingUntrustedEscapes(t *testing.T) {
	var buf bytes.Buffer
	p := &Printer{
		Out:     &buf,
		Err:     &buf,
		JSON:    false,
		NoColor: false,
	}

	maliciousUA := "curl/8.0 \x1b]52;c;cHdu\x07\x1b[2J\u009b31m"
	badge := p.Red("MALICIOUS\x1b]0;pwned-title\x07")
	p.Table([]string{"Agent", "Verdict"}, [][]string{
		{Truncate(maliciousUA, 40), badge},
	})
	p.KeyValues([]KV{
		{Key: "URI\x1b[2J", Value: "/wp-login.php?\x1b]52;c;abc\x07\x7f"},
	})

	out := buf.String()
	if strings.Contains(out, "\x1b]") || strings.Contains(out, "\x1b[2J") || strings.Contains(out, "\x07") || strings.Contains(out, "\x7f") || strings.Contains(out, "\u009b") {
		t.Fatalf("untrusted escape sequences leaked into terminal output: %q", out)
	}
	if !strings.Contains(out, "\x1b[31mMALICIOUS\x1b[0m") {
		t.Fatalf("expected trusted Red SGR sequence to be preserved, got %q", out)
	}
}

func TestFormatCurrencyMinor(t *testing.T) {
	if got := FormatCurrencyMinor(4900, "EUR"); got != "€49.00" {
		t.Fatalf("expected €49.00, got %q", got)
	}
	if got := FormatCurrencyMinor(125000, "JPY"); got != "¥125,000" {
		t.Fatalf("expected ¥125,000, got %q", got)
	}
	if got := FormatCurrencyMinor(65000, "KRW"); got != "₩65,000" {
		t.Fatalf("expected ₩65,000, got %q", got)
	}
	if got := FormatCurrencyMinor(9950, "CHF"); got != "99.50 CHF" {
		t.Fatalf("expected 99.50 CHF, got %q", got)
	}
}
