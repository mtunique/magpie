package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/access"
	"github.com/yetone/magpie/internal/provider"
)

// #7402: a quota-only hub on the same gateway must list even accounts
// without a reading, and must never relay the caller's URL or credentials.
func TestCliproxyCachedUsage(t *testing.T) {
	codexSignedIn(t, "unread@example.com", "paused@example.com")
	if err := provider.SetLoginOn("codex", "paused@example.com", false); err != nil {
		t.Fatal(err)
	}
	if err := provider.Save(provider.Provider{ID: "codex", Models: []string{"gpt-5.5", "gpt-6-sol"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	end := now.Add(2 * time.Hour)
	week := now.Add(3 * 24 * time.Hour)
	kept := map[string]any{
		"codex/me@example.com": map[string]any{
			"at": now, "quota": provider.SubscriptionQuota{Provider: "codex", User: "me@example.com", Plan: "plus",
				Windows: []provider.QuotaWindow{{Name: "5 hours", Used: 100, ResetsAt: &end}, {Name: "7 days", Used: 20, ResetsAt: &week}}},
		},
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(provider.Path()), "quotas.json"), mustJSON(kept), 0600); err != nil {
		t.Fatal(err)
	}
	provider.ForgetKeptCardsForTest()
	keys, secrets := newCaller(t, "Usage", "Full", "Held")
	for _, k := range []access.Key{keys[0], keys[2]} {
		if _, err := access.Update("access-key", access.Change{Key: k.ID, ReadOnly: true}); err != nil {
			t.Fatal(err)
		}
	}
	h := lanGuard(New().Handler())
	const base = "/v0/management/"
	call := func(method, path, secret, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, base+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		if secret != "" {
			r.Header.Set("Authorization", "Bearer "+secret)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := call("GET", "auth-files", secrets[0], "")
	if w.Code != 200 {
		t.Fatalf("auth-files: %d %s", w.Code, w.Body)
	}
	for _, secret := range []string{"", "not-a-key", secrets[1]} {
		if w := call("GET", "auth-files", secret, ""); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
			t.Fatalf("without read-only key: %d %s", w.Code, w.Body)
		}
	}
	var files struct {
		Files []struct {
			ID, Provider, Email string
			AuthIndex           string `json:"auth_index"`
			Disabled            bool
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &files); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	paused := ""
	for _, f := range files.Files {
		if f.Provider == "codex" && f.Email == "paused@example.com" && f.Disabled {
			paused = f.ID
		}
		if f.Provider == "codex" && !f.Disabled {
			if f.ID == "" || f.AuthIndex == "" || f.ID != f.AuthIndex {
				t.Fatalf("bad account identity: %+v", f)
			}
			ids[f.Email] = f.ID
		}
	}
	id, unread := ids["me@example.com"], ids["unread@example.com"]
	if id == "" || unread == "" || id == unread || paused == "" {
		t.Fatalf("want both enabled accounts with distinct stable ids: %s", w.Body)
	}
	for _, secret := range []string{"r-acct-1", "r-acct-2", secrets[0], secrets[1]} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("auth-files leaked a credential")
		}
	}
	if err := provider.SetAccountModels("codex", "me@example.com", []string{"gpt-5.5"}); err != nil {
		t.Fatal(err)
	}
	if w := call("GET", "auth-files/models?name="+url.QueryEscape(id), secrets[0], ""); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"id":"codex/gpt-5.5"`) || strings.Contains(w.Body.String(), "gpt-6-sol") {
		t.Fatalf("models: %d %s", w.Code, w.Body)
	}
	usageURL := "https://chatgpt.com/backend-api/wham/usage"
	post := func(id, method, target, secret string) *httptest.ResponseRecorder {
		return call("POST", "api-call", secret, string(mustJSON(map[string]any{
			"auth_index": id, "method": method, "url": target, "header": map[string]string{"Authorization": "Bearer $TOKEN$"},
		})))
	}
	w = post(id, "GET", usageURL, secrets[0])
	var response struct {
		Status int `json:"status_code"`
		Body   string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); w.Code != 200 || err != nil || response.Status != 200 {
		t.Fatalf("usage: %d %s (%v)", w.Code, w.Body, err)
	}
	var usage struct {
		Plan string `json:"plan_type"`
		Rate struct {
			Primary struct {
				Used     float64 `json:"used_percent"`
				Reset    int64   `json:"reset_at"`
				Duration int64   `json:"limit_window_seconds"`
			} `json:"primary_window"`
		} `json:"rate_limit"`
	}
	if err := json.Unmarshal([]byte(response.Body), &usage); err != nil || usage.Plan != "plus" || usage.Rate.Primary.Used != 100 || usage.Rate.Primary.Reset != end.Unix() || usage.Rate.Primary.Duration != 18000 {
		t.Fatalf("usage wrong: %s (%v)", response.Body, err)
	}
	w = post(unread, "GET", usageURL, secrets[0])
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("unread account must not report zero: %d %s", w.Code, w.Body)
	}
	if w := post(paused, "GET", usageURL, secrets[0]); w.Code != http.StatusNotFound {
		t.Fatalf("disabled account's usage was read: %d %s", w.Code, w.Body)
	}
	var reached atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()
	for _, tc := range []struct{ method, target string }{
		{"POST", usageURL}, {"GET", up.URL + "/private"}, {"GET", usageURL + "?other=1"},
		{"GET", "https://api.anthropic.com/api/oauth/usage"}, {"POST", "https://chatgpt.com/backend-api/wham/rate-limit-reset-credits/consume"},
	} {
		if w := post(id, tc.method, tc.target, secrets[0]); w.Code != http.StatusForbidden {
			t.Errorf("non-allowlisted read %s %s: %d %s", tc.method, tc.target, w.Code, w.Body)
		}
	}
	if reached.Load() != 0 {
		t.Fatal("the requested target received an HTTP request")
	}
	// Held keys must not see another account's readings even if the caller
	// knows the account index from an unheld key.
	for _, ch := range []struct {
		action string
		change access.Change
	}{
		{"accounts-key", access.Change{Key: keys[2].ID, Accounts: []string{unread}}},
		{"quotas-key", access.Change{Key: keys[2].ID, Quotas: true}},
		{"limit-key", access.Change{Key: keys[2].ID, Limit: &access.Limit{Period: "day", Tokens: 1}}},
	} {
		if _, err := access.Update(ch.action, ch.change); err != nil {
			t.Fatal(err)
		}
	}
	w = call("GET", "auth-files", secrets[2], "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "me@example.com") || !strings.Contains(w.Body.String(), "unread@example.com") {
		t.Fatalf("held list: %d %s", w.Code, w.Body)
	}
	if w := post(id, "GET", usageURL, secrets[2]); w.Code != http.StatusNotFound {
		t.Fatalf("held key read another account: %d %s", w.Code, w.Body)
	}
	if w := post(unread, "GET", usageURL, secrets[2]); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a quota read must not be gated on the inference budget: %d %s", w.Code, w.Body)
	}
	if w := call("POST", "reset-quota", secrets[0], "{}"); w.Code != http.StatusForbidden {
		t.Fatalf("reset-quota must be refused: %d %s", w.Code, w.Body)
	}
}

// The compatibility encodings use the routing windows, not display text
// or a vendor response assembled from guesses. The shapes are those read
// by T3's cliproxyApi.ts and provider-grok server/usageLimits.ts.
func TestCliproxyWindowEncodings(t *testing.T) {
	at := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	reset := at.Add(time.Hour)
	week := at.Add(3 * 24 * time.Hour)
	q := provider.SubscriptionQuota{
		ReadAt: &at,
		Windows: []provider.QuotaWindow{
			{Name: "5 hours", Used: 100, ResetSecs: 3600},
			{Name: "7 days", Used: 25, ResetsAt: &week},
			{Name: "7 days · Fable", Model: "fable", Span: 7 * 24 * time.Hour, Used: 100, ResetsAt: &week},
			{Name: "7 days · Opus", Model: "opus", Span: 7 * 24 * time.Hour, Used: 30},
			{Name: "Usage credits", Extra: true, Aside: true, Unit: "USD", Amount: 1, Limit: 4, Used: 25},
			{Name: "Extra usage", Text: true, Used: 100, Display: "In use"},
			{Name: "An unknown row", Used: 100, Aside: true},
		},
	}
	match := func(result any, want string) {
		t.Helper()
		got, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		var expected any
		if err := json.Unmarshal([]byte(want), &expected); err != nil {
			t.Fatal(err)
		}
		if string(got) != string(mustJSON(expected)) {
			t.Errorf("got %s\nwant %s", got, mustJSON(expected))
		}
	}
	match(cliproxyClaude(q), `{
		"five_hour":{"utilization":100,"resets_at":"2026-11-28T09:00:00Z"},
		"seven_day":{"utilization":25,"resets_at":"2026-12-01T08:00:00Z"},
		"limits":[{"kind":"weekly_scoped","percent":100,"resets_at":"2026-12-01T08:00:00Z","scope":{"model":{"display_name":"fable"}}},
			{"kind":"weekly_scoped","percent":30,"resets_at":null,"scope":{"model":{"display_name":"opus"}}}],
		"extra_usage":{"is_enabled":true,"monthly_limit":null,"used_credits":null,"utilization":25}
	}`)
	match(cliproxyGrok(provider.SubscriptionQuota{Windows: []provider.QuotaWindow{
		{Name: "On-demand", Used: 100, Aside: true},
		{Name: "7 days", Used: 42.5, Span: 7 * 24 * time.Hour, ResetsAt: &reset},
	}}), `{"config":{"creditUsagePercent":42.5,"currentPeriod":{"type":"USAGE_PERIOD_TYPE_WEEKLY","end":"2026-11-28T09:00:00Z"}}}`)
	match(cliproxyGrok(provider.SubscriptionQuota{Windows: []provider.QuotaWindow{
		{Name: "Month", Used: 0, Span: 30 * 24 * time.Hour, ResetsAt: &week},
	}}), `{"config":{"creditUsagePercent":0,"currentPeriod":{"type":"USAGE_PERIOD_TYPE_MONTHLY","end":"2026-12-01T08:00:00Z"}}}`)
	match(cliproxyCredits(&provider.ResetCredits{Count: 1, Each: []provider.ResetCard{{ID: "fixture-credit", Until: &week}}}, at),
		`{"credits":[{"id":"fixture-credit","status":"available","reset_type":"codex_rate_limits","expires_at":"2026-12-01T08:00:00Z"}]}`)
	if cliproxyCredits(&provider.ResetCredits{Count: 1}, at) != nil {
		t.Fatal("a count alone is not a credit list")
	}
	unknown := provider.SubscriptionQuota{Windows: []provider.QuotaWindow{{Name: "Allowance", Text: true, Used: 0}}}
	if cliproxyClaude(unknown) != nil || cliproxyCodex(unknown) != nil || cliproxyGrok(unknown) != nil {
		t.Fatal("a text-only row is not a quota reading")
	}
	if got := cliproxyReset(provider.SubscriptionQuota{}, provider.QuotaWindow{ResetSecs: 3600}); got != nil {
		t.Fatalf("an undated relative reset drifted into the future: %v", got)
	}
}
