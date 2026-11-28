package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/access"
	"github.com/yetone/magpie/internal/plugin"
	"github.com/yetone/magpie/internal/provider"
	"github.com/yetone/magpie/internal/testenv"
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
	// A model-route cache built for one key's pool cannot survive a
	// change to that key's account restriction.
	w = call("GET", "auth-files/models?name="+url.QueryEscape(unread), secrets[2], "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "gpt-6-sol") {
		t.Fatalf("unread account model list: %d %s", w.Code, w.Body)
	}
	if _, err := access.Update("accounts-key", access.Change{Key: keys[2].ID, Accounts: []string{id}}); err != nil {
		t.Fatal(err)
	}
	w = call("GET", "auth-files/models?name="+url.QueryEscape(id), secrets[2], "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "gpt-5.5") || strings.Contains(w.Body.String(), "gpt-6-sol") {
		t.Fatalf("changed key's model list: %d %s", w.Code, w.Body)
	}
	if w := call("GET", "auth-files/models?name="+url.QueryEscape(unread), secrets[2], ""); w.Code != http.StatusNotFound {
		t.Fatalf("previous account still visible: %d %s", w.Code, w.Body)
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
	match(cliproxyClaude(q, nil), `{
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
	if cliproxyClaude(unknown, nil) != nil || cliproxyCodex(unknown) != nil || cliproxyGrok(unknown) != nil {
		t.Fatal("a text-only row is not a quota reading")
	}
	if got := cliproxyReset(provider.SubscriptionQuota{}, provider.QuotaWindow{ResetSecs: 3600}); got != nil {
		t.Fatalf("an undated relative reset drifted into the future: %v", got)
	}
}

// The vendor's per-plan lists, not the provider's union, delimit the
// account pool T3 should use to recover a thread.
func TestCliproxyModelEntitlement(t *testing.T) {
	codexFreeBesidePro(t)
	p, err := provider.Find("codex")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	p, err = provider.Find("codex")
	if err != nil {
		t.Fatal(err)
	}
	eligible, _, _ := p.AccountsFor("gpt-6.1-sol", nil)
	if len(eligible) != 1 || eligible[0].Account.User != "pro@example.com" {
		t.Fatal("fixture's model must be Pro-only")
	}
	call := cliproxyTestClient(t)
	files := cliproxyTestFiles(t, call)
	for _, a := range files {
		if a.Provider != "codex" || a.Disabled {
			t.Fatalf("unexpected account %+v", a)
		}
		w := call("GET", cliproxyModels+"?name="+url.QueryEscape(a.ID), "")
		var models struct{ Models []struct{ ID string } }
		if err := json.Unmarshal(w.Body.Bytes(), &models); err != nil || w.Code != 200 {
			t.Fatalf("models %d %s", w.Code, w.Body)
		}
		has := func(id string) bool {
			return slices.ContainsFunc(models.Models, func(m struct{ ID string }) bool { return m.ID == id })
		}
		if !has("gpt-6-luna") || has("gpt-6.1-sol") != (a.Email == "pro@example.com") || has("codex/gpt-6.1-sol") != (a.Email == "pro@example.com") {
			t.Errorf("%s: incorrect route list: %s", a.Email, w.Body)
		}
	}
	if len(files) != 2 {
		t.Fatalf("expected two accounts, got %d", len(files))
	}
}

type cliproxyTestCall func(method, path, body string) *httptest.ResponseRecorder

func cliproxyTestClient(t *testing.T) cliproxyTestCall {
	t.Helper()
	keys, secrets := newCaller(t, "T3 quota")
	if _, err := access.Update("access-key", access.Change{Key: keys[0].ID, ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	h := lanGuard(New().Handler())
	return func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer "+secrets[0])
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
}

func cliproxyTestFiles(t *testing.T, call cliproxyTestCall) []cliproxyAccount {
	t.Helper()
	w := call("GET", cliproxyAuthFiles, "")
	var out struct{ Files []cliproxyAccount }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 || len(out.Files) == 0 {
		t.Fatalf("auth files %d %s", w.Code, w.Body)
	}
	return out.Files
}

func TestCliproxyExcludesMonitoringOnly(t *testing.T) {
	codexFreeBesidePro(t)
	p, err := provider.Find("codex")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	call := cliproxyTestClient(t)
	files := cliproxyTestFiles(t, call)
	if len(files) != 2 || files[0].Disabled || files[1].Disabled {
		t.Fatalf("expected enabled pool before Select none: %+v", files)
	}
	p, err = provider.Find("codex")
	if err != nil {
		t.Fatal(err)
	}
	p.Models, p.NoModels = nil, true
	if err = provider.Save(*p); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := provider.Resolve("codex/gpt-6.1-sol"); ok {
		t.Fatal("fixture routes a monitor-only provider")
	}
	for _, a := range cliproxyTestFiles(t, call) {
		if !a.Disabled {
			t.Errorf("monitor-only provider advertised enabled account %s", a.Email)
		}
		w := call("GET", cliproxyModels+"?name="+url.QueryEscape(a.ID), "")
		if w.Code != http.StatusNotFound {
			t.Errorf("disabled account's model list: %d %s", w.Code, w.Body)
		}
	}
}

func TestCliproxyExcludesSwitchOnlyClaude(t *testing.T) {
	claudeMadeFirst(t, false)
	call := cliproxyTestClient(t)
	found := false
	for _, a := range cliproxyTestFiles(t, call) {
		if a.Provider == "claude" && !a.Disabled {
			found = true
		}
	}
	if !found {
		t.Fatal("fixture has no enabled Claude")
	}
	if err := provider.SetSwitchOnly("claude", true); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, a := range cliproxyTestFiles(t, call) {
		if a.Provider != "claude" {
			continue
		}
		found = true
		if !a.Disabled {
			t.Errorf("switch-only Claude %s advertised enabled", a.Email)
		}
	}
	if !found {
		t.Fatal("missing disabled Claude accounts")
	}
}

// A renamed Fable model must still match its actual model-specific weekly
// window in T3; a renamed Sonnet must not inherit that window.
func TestCliproxyClaudeAliasQuota(t *testing.T) {
	claudeMadeFirst(t, false)
	const user = "cliproxy-alias@example.com"
	if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), ".claude.json"), mustJSON(map[string]any{"oauthAccount": map[string]string{"emailAddress": user, "accountUuid": "cliproxy-alias-test"}}), 0600); err != nil {
		t.Fatal(err)
	}
	provider.ForgetAccounts()
	if err := provider.Save(provider.Provider{ID: "claude", Models: []string{"claude-fable-5", "claude-sonnet-5"}}); err != nil {
		t.Fatal(err)
	}
	for native, alias := range map[string]string{"claude-fable-5": "fast", "claude-sonnet-5": "quick"} {
		if _, _, err := provider.SetModelID("claude/"+native, alias); err != nil {
			t.Fatal(err)
		}
	}
	end := time.Now().Add(time.Hour).Truncate(time.Second)
	provider.NoteClaudeLimits(user, []provider.ClaudeLimit{
		{Kind: "five_hour", Used: 0.1, ResetsAt: end.Unix()},
		{Kind: "seven_day", Used: 0.2, ResetsAt: end.Unix()},
		{Kind: "seven_day_overage_included", Used: 1, ResetsAt: end.Unix()},
	})
	call := cliproxyTestClient(t)
	for _, a := range cliproxyTestFiles(t, call) {
		if a.Provider != "claude" || a.Email != user {
			continue
		}
		w := call("GET", cliproxyModels+"?name="+url.QueryEscape(a.ID), "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"id":"claude/fast"`) {
			t.Fatalf("alias not offered: %d %s", w.Code, w.Body)
		}
		w = call("POST", cliproxyAPICall, string(mustJSON(map[string]string{"auth_index": a.ID, "method": "GET", "url": cliproxyClaudeUsage})))
		var response struct {
			Status int `json:"status_code"`
			Body   string
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != 200 || response.Status != 200 {
			t.Fatalf("usage %d %s", w.Code, w.Body)
		}
		var usage struct {
			Limits []struct {
				Percent float64
				Reset   time.Time `json:"resets_at"`
				Scope   struct {
					Model struct {
						Name string `json:"display_name"`
					}
				}
			}
		}
		if err := json.Unmarshal([]byte(response.Body), &usage); err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, l := range usage.Limits {
			if l.Percent != 100 || !l.Reset.Equal(end) {
				t.Errorf("wrong scoped window: %+v", l)
			}
			got[l.Scope.Model.Name] = true
		}
		if !got["fable"] || !got["fast"] || got["quick"] {
			t.Fatalf("incorrect scoped aliases: %s", response.Body)
		}
		return
	}
	t.Fatal("no Claude account")
}

// A compatibility response uses Magpie's elapsed-window convention on
// both absolute and relative cached resets, without mutating the cache.
func TestCliproxyElapsedWindows(t *testing.T) {
	at := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	now := at.Add(2 * time.Hour)
	past, future := at.Add(time.Hour), at.Add(3*time.Hour)
	q := provider.SubscriptionQuota{ReadAt: &at, Windows: []provider.QuotaWindow{
		{Name: "5 hours", Used: 100, ResetsAt: &past, ResetSecs: 3600},
		{Name: "7 days", Used: 100, ResetSecs: 3600},
		{Name: "7 days · Fable", Used: 100, Model: "fable", ResetsAt: &future, Span: 7 * 24 * time.Hour},
	}}
	raw := cliproxyCurrentQuota(q, now)
	for _, w := range raw.Windows[:2] {
		if w.Used != 0 || cliproxyReset(raw, w) != nil {
			t.Errorf("expired window still spent: %+v", w)
		}
	}
	if raw.Windows[2].Used != 100 || !raw.Windows[2].ResetsAt.Equal(future) {
		t.Fatal("future window changed")
	}
	if q.Windows[0].Used != 100 || q.Windows[1].ResetSecs != 3600 {
		t.Fatal("source cache mutated")
	}
}

func TestCliproxyCodexWorkspaceIdentity(t *testing.T) {
	codexSignedIn(t)
	claims := func(v map[string]any) string { return "h." + base64.RawURLEncoding.EncodeToString(mustJSON(v)) + ".s" }
	auth := func(workspace string) map[string]any {
		id := map[string]any{"email": "same@example.com", "https://api.openai.com/auth": map[string]any{"chatgpt_account_id": workspace, "chatgpt_plan_type": "team"}}
		return map[string]any{"auth_mode": "chatgpt", "tokens": map[string]any{"id_token": claims(id), "account_id": workspace,
			"access_token": claims(map[string]any{"exp": time.Now().Add(time.Hour).Unix()}), "refresh_token": "fixture-refresh-" + workspace}}
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), ".codex", "auth.json"), mustJSON(auth("ws-one")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(provider.Path()), "logins.json"), mustJSON([]map[string]any{
		{"agent": "codex", "user": "same@example.com · Team · ws-two", "plan": "team", "on": true, "seen": time.Now(), "auth": auth("ws-two")},
	}), 0600); err != nil {
		t.Fatal(err)
	}
	provider.ForgetAccounts()
	call := cliproxyTestClient(t)
	w := call("GET", cliproxyAuthFiles, "")
	var out struct {
		Files []struct {
			ID, Email, Provider string
			Identity            struct {
				Workspace string `json:"chatgpt_account_id"`
			} `json:"id_token"`
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
		t.Fatalf("auth-files: %d %s", w.Code, w.Body)
	}
	workspaces := map[string]bool{}
	ids := map[string]bool{}
	for _, f := range out.Files {
		if f.Provider != "codex" {
			continue
		}
		if f.Email != "same@example.com" {
			t.Errorf("not canonical email: %q", f.Email)
		}
		workspaces[f.Identity.Workspace] = true
		ids[f.ID] = true
	}
	if !workspaces["ws-one"] || !workspaces["ws-two"] || len(workspaces) != 2 || len(ids) != 2 {
		t.Fatalf("want two distinct workspace identities: %s", w.Body)
	}
	if strings.Contains(w.Body.String(), "fixture-refresh-") || strings.Contains(w.Body.String(), "access_token") {
		t.Fatal("credential leaked")
	}
}

// Grok is now supplied by its installed plugin. The compatibility route
// must use the plugin's per-login cache, not a retired built-in reader.
func TestCliproxyGrokPluginQuota(t *testing.T) {
	bun := testenv.Bun(t)
	fresh(t)
	t.Setenv("MAGPIE_BUN", bun)
	t.Setenv("FAKE_ID", "grok")
	t.Cleanup(plugin.Settle)
	end := time.Now().Add(time.Hour).Truncate(time.Second)
	windows := filepath.Join(t.TempDir(), "windows.json")
	if err := os.WriteFile(windows, mustJSON(map[string]any{"a@fake": []map[string]any{
		{"name": "7 days", "used": 42.5, "span": 604800, "resetsAt": end},
		{"name": "On-demand", "used": 100, "aside": true},
	}}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_WINDOWS", windows)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	abs, _ := filepath.Abs("../plugin/testdata/fake/index.js")
	if _, err := plugin.Add(ctx, abs); err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.Providers(ctx); err != nil {
		t.Fatal(err)
	}
	// Exercise the fixture plugin's OAuth callback directly; the real
	// Grok sign-in UI would first try to install the vendor's CLI.
	auth, err := plugin.Authorize(ctx, "grok", 1, map[string]string{"where": "work", "team": "a"}, plugin.NewAccount)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.Finish(ctx, auth.Session, "good"); err != nil {
		t.Fatal(err)
	}
	provider.ForgetAccounts()
	q := provider.LoginUsage(ctx, "grok")["a@fake"]
	if q.Error != "" || len(q.Windows) < 1 || q.Windows[0].Used != 42.5 {
		t.Fatalf("fake Grok quota was not read: %+v", q)
	}
	call := cliproxyTestClient(t)
	for _, a := range cliproxyTestFiles(t, call) {
		if a.Provider != "xai" || a.Disabled {
			continue
		}
		w := call("POST", cliproxyAPICall, string(mustJSON(map[string]string{"auth_index": a.ID, "method": "GET", "url": cliproxyGrokUsage})))
		var response struct {
			Status int `json:"status_code"`
			Body   string
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != 200 || response.Status != 200 {
			t.Fatalf("usage %d %s", w.Code, w.Body)
		}
		var usage struct {
			Config struct {
				Used   float64 `json:"creditUsagePercent"`
				Period struct {
					Type string
					End  time.Time
				} `json:"currentPeriod"`
			}
		}
		if err := json.Unmarshal([]byte(response.Body), &usage); err != nil || usage.Config.Used != 42.5 || usage.Config.Period.Type != "USAGE_PERIOD_TYPE_WEEKLY" || !usage.Config.Period.End.Equal(end) {
			t.Fatalf("Grok usage: %s (%v)", response.Body, err)
		}
		return
	}
	t.Fatal("enabled Grok plugin account not listed")
}

// Expose exactly the same elapsed window from a hot reading and from
// its persisted copy. Only the test's explicit quota read reaches a
// local fake vendor, neither of the two compatibility calls does.
func TestCliproxyElapsedCacheRoundTrip(t *testing.T) {
	codexSignedIn(t)
	past, future := time.Now().Add(-time.Hour).Truncate(time.Second), time.Now().Add(time.Hour).Truncate(time.Second)
	var reads atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/backend-api/wham/usage" {
			w.WriteHeader(404)
			return
		}
		reads.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"plan_type": "plus", "rate_limit": map[string]any{
			"allowed": true, "primary_window": map[string]any{"used_percent": 100, "limit_window_seconds": 18000, "reset_at": past.Unix(), "reset_after_seconds": 3600},
			"secondary_window": map[string]any{"used_percent": 25, "limit_window_seconds": 604800, "reset_at": future.Unix()},
		}})
	}))
	defer up.Close()
	was := provider.CodexBase
	provider.CodexBase = up.URL + "/backend-api/codex"
	t.Cleanup(func() { provider.CodexBase = was })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	q := provider.LoginUsage(ctx, "codex")["me@example.com"]
	if q.Error != "" || len(q.Windows) != 2 || q.Windows[0].Used != 100 {
		t.Fatalf("fixture did not retain the expired live reading: %+v", q)
	}
	call := cliproxyTestClient(t)
	files := cliproxyTestFiles(t, call)
	if len(files) != 1 {
		t.Fatalf("fixture has %d accounts", len(files))
	}
	body := string(mustJSON(map[string]string{"auth_index": files[0].ID, "method": "GET", "url": cliproxyCodexUsage}))
	read := func() string {
		t.Helper()
		w := call("POST", cliproxyAPICall, body)
		var res struct {
			Status int `json:"status_code"`
			Body   string
		}
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != 200 || res.Status != 200 {
			t.Fatalf("usage %d %s", w.Code, w.Body)
		}
		var usage struct {
			Rate struct {
				Primary struct {
					Used  float64 `json:"used_percent"`
					Reset *int64  `json:"reset_at"`
				} `json:"primary_window"`
				Secondary struct {
					Used  float64 `json:"used_percent"`
					Reset *int64  `json:"reset_at"`
				} `json:"secondary_window"`
			} `json:"rate_limit"`
		}
		if err := json.Unmarshal([]byte(res.Body), &usage); err != nil || usage.Rate.Primary.Used != 0 || usage.Rate.Primary.Reset != nil || usage.Rate.Secondary.Used != 25 || usage.Rate.Secondary.Reset == nil || *usage.Rate.Secondary.Reset != future.Unix() {
			t.Fatalf("elapsed usage %s (%v)", res.Body, err)
		}
		return res.Body
	}
	hot := read()
	provider.StaleAllowance("codex", "me@example.com")
	provider.ForgetKeptCardsForTest()
	if cold := read(); hot != cold {
		t.Errorf("hot/cold cache differ: %s / %s", hot, cold)
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("upstream read %d times, want one", n)
	}
}

// T3 fans out model and quota reads for the accounts in parallel. Check
// that a shared routing index and the per-account cache never mix records.
func TestCliproxyConcurrentPool(t *testing.T) {
	users := []string{"me@example.com"}
	for i := 1; i < 24; i++ {
		users = append(users, fmt.Sprintf("cliproxy-pool-%02d@example.com", i))
	}
	codexSignedIn(t, users[1:]...)
	if err := provider.Save(provider.Provider{ID: "codex", Models: []string{"gpt-5.5"}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	want := map[string]float64{}
	kept := map[string]any{}
	for i, user := range users {
		used := float64(i + 1)
		want[user] = used
		end := now.Add(time.Hour + time.Duration(i)*time.Minute)
		kept["codex/"+user] = map[string]any{"at": now, "quota": provider.SubscriptionQuota{Provider: "codex", User: user, Windows: []provider.QuotaWindow{{Name: "5 hours", Used: used, ResetsAt: &end}}}}
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(provider.Path()), "quotas.json"), mustJSON(kept), 0600); err != nil {
		t.Fatal(err)
	}
	provider.ForgetKeptCardsForTest()
	call := cliproxyTestClient(t)
	files := cliproxyTestFiles(t, call)
	if len(files) != len(users) {
		t.Fatalf("listed %d accounts, want %d", len(files), len(users))
	}
	var wg sync.WaitGroup
	for _, a := range files {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := call("GET", cliproxyModels+"?name="+url.QueryEscape(a.ID), "")
			if w.Code != 200 || !strings.Contains(w.Body.String(), "gpt-5.5") {
				t.Errorf("%s models %d %s", a.Email, w.Code, w.Body)
				return
			}
			w = call("POST", cliproxyAPICall, string(mustJSON(map[string]string{"auth_index": a.ID, "method": "GET", "url": cliproxyCodexUsage})))
			var res struct {
				Status int `json:"status_code"`
				Body   string
			}
			if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != 200 || res.Status != 200 {
				t.Errorf("%s usage %d %s", a.Email, w.Code, w.Body)
				return
			}
			var q struct {
				Rate struct {
					Primary struct {
						Used  float64 `json:"used_percent"`
						Reset int64   `json:"reset_at"`
					} `json:"primary_window"`
				} `json:"rate_limit"`
			}
			used, ok := want[a.Email]
			if err := json.Unmarshal([]byte(res.Body), &q); err != nil || !ok || q.Rate.Primary.Used != used || q.Rate.Primary.Reset != now.Add(time.Hour+time.Duration(used-1)*time.Minute).Unix() {
				t.Errorf("%s's reading mixed with another account: %s", a.Email, res.Body)
			}
		}()
	}
	wg.Wait()
}
