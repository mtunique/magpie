package gateway

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/yetone/magpie/internal/access"
	"github.com/yetone/magpie/internal/provider"
)

// A deliberately read-only subset of CLIProxyAPI's management API (#7402).
// The caller's read-only key is the opt-in. These routes never use the
// supplied headers, data or URL to make a request; the URL only selects
// a representation of an account's existing quota card.
const (
	cliproxyAuthFiles = "/v0/management/auth-files"
	cliproxyModels    = cliproxyAuthFiles + "/models"
	cliproxyAPICall   = "/v0/management/api-call"

	cliproxyCodexUsage   = "https://chatgpt.com/backend-api/wham/usage"
	cliproxyCodexCredits = "https://chatgpt.com/backend-api/wham/rate-limit-reset-credits"
	cliproxyClaudeUsage  = "https://api.anthropic.com/api/oauth/usage"
	cliproxyGrokUsage    = "https://cli-chat-proxy.grok.com/v1/billing?format=credits"
)

type cliproxyAccount struct {
	ID        string `json:"id"`
	AuthIndex string `json:"auth_index"`
	Provider  string `json:"provider"`
	Email     string `json:"email,omitempty"`
	Disabled  bool   `json:"disabled"`
	p         provider.Provider
	a         provider.AccountRef
}

func cliproxyProvider(id string) string {
	switch id {
	case "claude", "codex":
		return id
	case "grok":
		return "xai"
	}
	return ""
}

func cliproxyScope(w http.ResponseWriter, r *http.Request) (*quotaScope, bool) {
	who := access.Caller(r.Context())
	if who.KeyID == "" || !who.ReadOnly || !local(r) && !sharedWith(r) {
		writeError(w, provider.Chat, http.StatusForbidden, "CLIProxyAPI quota compatibility requires an enabled read-only magpie gateway key")
		return nil, false
	}
	return scopeQuotas(w, r)
}

// cliproxyAccounts includes unrated accounts: omitting one would make a
// client think it knows the recovery time of the whole pool. Only signed-in
// subscription accounts, not similarly named API keys, belong to it.
func cliproxyAccounts(scope *quotaScope) []cliproxyAccount {
	out := []cliproxyAccount{}
	for _, p := range provider.All() {
		kind := cliproxyProvider(p.ID)
		if kind == "" || p.Account == nil || !scope.provider(p.ID) {
			continue
		}
		on := accountsOnNow(p)
		for _, a := range p.AccountIDs() {
			if a.Key || scope != nil && !scope.who.AllowsAccount(p.ID, a.ID) {
				continue
			}
			id := p.ID + "/" + a.ID
			out = append(out, cliproxyAccount{
				ID: id, AuthIndex: id, Provider: kind, Email: a.User,
				Disabled: p.Off || !on[strings.ToLower(a.User)], p: p, a: a,
			})
		}
	}
	return out
}

func cliproxyAccountByID(scope *quotaScope, id string) (cliproxyAccount, bool) {
	for _, a := range cliproxyAccounts(scope) {
		if a.ID == id && !a.Disabled {
			return a, true
		}
	}
	return cliproxyAccount{}, false
}

func (s *Server) cliproxyAuthFiles(w http.ResponseWriter, r *http.Request) {
	scope, ok := cliproxyScope(w, r)
	if ok {
		writeJSON(w, http.StatusOK, map[string]any{"files": cliproxyAccounts(scope)})
	}
}

func (s *Server) cliproxyModels(w http.ResponseWriter, r *http.Request) {
	scope, ok := cliproxyScope(w, r)
	if !ok {
		return
	}
	a, ok := cliproxyAccountByID(scope, r.URL.Query().Get("name"))
	if !ok {
		writeError(w, provider.Chat, http.StatusNotFound, "account not found")
		return
	}
	type model struct {
		ID string `json:"id"`
	}
	out := []model{}
	seen := map[string]bool{}
	noAPI := a.p.NoAPI()
	available := a.p.Available()
	models := slices.Concat(available, a.p.ExposedOf(available))
	for _, m := range models {
		if seen[m.ID] || noAPI(m.ID) || scope != nil && !modelListed(scope.who, a.p, m.ID) || !a.p.AccountServes(a.a.User, m.ID) {
			continue
		}
		seen[m.ID] = true
		out = append(out, model{m.ID}, model{a.p.ID + "/" + m.ID})
	}
	// A missing list is unknown, not a declaration that the account
	// serves no models. A known list filtered to nothing really is empty.
	if len(models) == 0 {
		writeError(w, provider.Chat, http.StatusServiceUnavailable, "account's models are not known")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": out})
}

func (s *Server) cliproxyAPICall(w http.ResponseWriter, r *http.Request) {
	scope, ok := cliproxyScope(w, r)
	if !ok {
		return
	}
	var req struct {
		AuthIndex string `json:"auth_index"`
		Method    string `json:"method"`
		URL       string `json:"url"`
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil || json.Unmarshal(body, &req) != nil || req.AuthIndex == "" || req.Method == "" || req.URL == "" {
		writeError(w, provider.Chat, http.StatusBadRequest, "expected auth_index, method and url")
		return
	}
	a, ok := cliproxyAccountByID(scope, req.AuthIndex)
	if !ok {
		writeError(w, provider.Chat, http.StatusNotFound, "account not found")
		return
	}
	allowed := req.Method == http.MethodGet && (a.Provider == "codex" && (req.URL == cliproxyCodexUsage || req.URL == cliproxyCodexCredits) ||
		a.Provider == "claude" && req.URL == cliproxyClaudeUsage ||
		a.Provider == "xai" && req.URL == cliproxyGrokUsage)
	if !allowed {
		writeError(w, provider.Chat, http.StatusForbidden, "only cached subscription quota reads are supported")
		return
	}
	now := time.Now()
	for _, q := range scope.cards(provider.CachedCards(now)) {
		if q.From != "" || q.Kind != "subscription" || q.Provider != a.p.ID || !strings.EqualFold(q.User, a.a.User) || q.Error != "" {
			continue
		}
		if q.Plan == "" {
			q.Plan = a.a.Plan
		}
		var result any
		switch req.URL {
		case cliproxyCodexUsage:
			result = cliproxyCodex(q)
		case cliproxyCodexCredits:
			result = cliproxyCredits(q.Resets, now)
		case cliproxyClaudeUsage:
			result = cliproxyClaude(q)
		case cliproxyGrokUsage:
			result = cliproxyGrok(q)
		}
		if result != nil {
			b, err := json.Marshal(result)
			if err == nil {
				writeJSON(w, http.StatusOK, map[string]any{"status_code": http.StatusOK, "body": string(b)})
				return
			}
		}
		break
	}
	writeError(w, provider.Chat, http.StatusServiceUnavailable, "no cached quota reading for this account")
}

// The cached windows carry their own scope and span, unlike the flattened
// /v1/magpie/quotas response. A text or wallet row is not a percentage.
func cliproxyWindow(w provider.QuotaWindow) bool {
	return !w.Text && !w.Unlimited && !w.Aside && w.Lane == "" && w.Balance == nil &&
		!math.IsNaN(w.Used) && !math.IsInf(w.Used, 0) && w.Used >= 0
}

func cliproxySpan(w provider.QuotaWindow) time.Duration {
	if w.Span > 0 {
		return w.Span
	}
	switch w.Name {
	case "5 hours":
		return 5 * time.Hour
	case "7 days":
		return 7 * 24 * time.Hour
	case "Month":
		return 30 * 24 * time.Hour
	}
	return 0
}

// A relative reset is relative to the original reading, not to each poll.
func cliproxyReset(q provider.SubscriptionQuota, w provider.QuotaWindow) *time.Time {
	if w.ResetsAt != nil {
		return w.ResetsAt
	}
	at := q.ReadAt
	if at == nil {
		at = q.AsOf
	}
	if at != nil && w.ResetSecs > 0 {
		t := at.Add(time.Duration(w.ResetSecs) * time.Second)
		return &t
	}
	return nil
}

func cliproxyCodex(q provider.SubscriptionQuota) any {
	windows := map[string]any{}
	for _, w := range q.Windows {
		if !cliproxyWindow(w) || w.Model != "" || w.Pool != "" {
			continue
		}
		span := cliproxySpan(w)
		var name string
		switch span {
		case 5 * time.Hour:
			name = "primary_window"
		case 7 * 24 * time.Hour:
			name = "secondary_window"
		default:
			continue
		}
		var reset any
		if t := cliproxyReset(q, w); t != nil {
			reset = t.Unix()
		}
		windows[name] = map[string]any{"used_percent": w.Used, "reset_at": reset, "limit_window_seconds": int64(span / time.Second)}
	}
	if len(windows) == 0 {
		return nil
	}
	return map[string]any{"plan_type": q.Plan, "rate_limit": windows}
}

// Only credits that were actually read, with the expiry the client needs.
// An aggregate without individual expiries cannot be represented faithfully.
func cliproxyCredits(r *provider.ResetCredits, now time.Time) any {
	if r == nil || r.Count != len(r.Each) {
		return nil
	}
	out := []map[string]any{}
	for _, c := range r.Each {
		if c.ID == "" || c.Until == nil {
			return nil
		}
		if c.Until.After(now) {
			out = append(out, map[string]any{"id": c.ID, "status": "available", "reset_type": "codex_rate_limits", "expires_at": c.Until})
		}
	}
	return map[string]any{"credits": out}
}

func cliproxyClaude(q provider.SubscriptionQuota) any {
	out := map[string]any{}
	limits := []map[string]any{}
	for _, w := range q.Windows {
		if w.Extra && !w.Text && w.Limit > 0 && w.Unit != "" && !math.IsNaN(w.Used) && !math.IsInf(w.Used, 0) && w.Used >= 0 {
			// Magpie knows the utilization, not Anthropic's currency-scaled credit count.
			out["extra_usage"] = map[string]any{"is_enabled": true, "monthly_limit": nil, "used_credits": nil, "utilization": w.Used}
		}
		if !cliproxyWindow(w) {
			continue
		}
		reset := cliproxyReset(q, w)
		if w.Model != "" && cliproxySpan(w) == 7*24*time.Hour {
			limits = append(limits, map[string]any{"kind": "weekly_scoped", "percent": w.Used, "resets_at": reset,
				"scope": map[string]any{"model": map[string]string{"display_name": w.Model}}})
			continue
		}
		if w.Model != "" || w.Pool != "" {
			continue
		}
		switch w.Name {
		case "5 hours":
			out["five_hour"] = map[string]any{"utilization": w.Used, "resets_at": reset}
		case "7 days":
			out["seven_day"] = map[string]any{"utilization": w.Used, "resets_at": reset}
		}
	}
	if len(out) == 0 && len(limits) == 0 {
		return nil
	}
	if len(limits) > 0 {
		out["limits"] = limits
	}
	return out
}

// Grok's plugin retains the subscription's billing percentage and period
// (but not the exact period start); its on-demand and transient rate-limit
// rows are separate from that billing window.
func cliproxyGrok(q provider.SubscriptionQuota) any {
	for _, w := range q.Windows {
		if !cliproxyWindow(w) || w.Model != "" || w.Pool != "" {
			continue
		}
		var kind string
		switch w.Name {
		case "7 days":
			kind = "USAGE_PERIOD_TYPE_WEEKLY"
		case "Month":
			kind = "USAGE_PERIOD_TYPE_MONTHLY"
		case "Allowance":
		default:
			continue
		}
		period := map[string]any{}
		if kind != "" {
			period["type"] = kind
		}
		if t := cliproxyReset(q, w); t != nil {
			period["end"] = t
		}
		return map[string]any{"config": map[string]any{"creditUsagePercent": w.Used, "currentPeriod": period}}
	}
	return nil
}
