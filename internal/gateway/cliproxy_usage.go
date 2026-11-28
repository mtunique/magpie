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
	"github.com/yetone/magpie/internal/lazyre"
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
	ID        string            `json:"id"`
	AuthIndex string            `json:"auth_index"`
	Provider  string            `json:"provider"`
	Email     string            `json:"email,omitempty"`
	Disabled  bool              `json:"disabled"`
	Identity  *cliproxyIdentity `json:"id_token,omitempty"`
	p         *provider.Provider
	a         provider.AccountRef
}

// Only public workspace metadata in this protocol field, never a token.
type cliproxyIdentity struct {
	Workspace string `json:"chatgpt_account_id"`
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

// The catalog hold already shares builds between overlapping requests and
// drops them on account/model/config changes. No key or permission decision
// is cached: every request still checks the caller's current quota scope.
type cliproxyIndex struct {
	files      []cliproxyAccount
	byID       map[string]cliproxyAccount
	byProvider map[string][]cliproxyAccount
	refs       map[string][]provider.AccountRef
}

func cliproxyAccountsIndex() cliproxyIndex {
	return provider.Held("cliproxy-accounts", func() cliproxyIndex {
		out := cliproxyIndex{files: []cliproxyAccount{}, byID: map[string]cliproxyAccount{}, byProvider: map[string][]cliproxyAccount{}, refs: map[string][]provider.AccountRef{}}
		for _, p := range provider.All() {
			kind := cliproxyProvider(p.ID)
			if kind == "" || p.Account == nil {
				continue
			}
			disabled := !p.On() || p.Hidden || p.ServesNone()
			on := accountsOnNow(p)
			refs := p.AccountIDs()
			out.refs[p.ID] = refs
			var identities map[string]provider.CodexQuotaIdentity
			if kind == "codex" {
				identities = provider.CodexQuotaIdentities()
			}
			for _, a := range refs {
				if a.Key {
					continue
				}
				id := p.ID + "/" + a.ID
				f := cliproxyAccount{ID: id, AuthIndex: id, Provider: kind, Email: a.User,
					Disabled: disabled || !on[strings.ToLower(a.User)], p: &p, a: a}
				if pub, ok := identities[strings.ToLower(strings.TrimSpace(a.User))]; ok {
					f.Email = pub.Email
					f.Identity = &cliproxyIdentity{Workspace: pub.WorkspaceID}
				}
				out.files = append(out.files, f)
				out.byID[id] = f
				out.byProvider[p.ID] = append(out.byProvider[p.ID], f)
			}
		}
		return out
	})
}

func (a cliproxyAccount) allowed(scope *quotaScope) bool {
	return scope.provider(a.p.ID) && (scope == nil || scope.who.AllowsAccount(a.p.ID, a.a.ID))
}

// Include unrated accounts: omitting them would make T3 think the whole
// pool's recovery time is known. Accounts not routed are disabled.
func cliproxyAccounts(scope *quotaScope) []cliproxyAccount {
	out := []cliproxyAccount{}
	for _, a := range cliproxyAccountsIndex().files {
		if a.allowed(scope) {
			out = append(out, a)
		}
	}
	return out
}

func cliproxyAccountByID(scope *quotaScope, id string) (cliproxyAccount, bool) {
	a, ok := cliproxyAccountsIndex().byID[id]
	return a, ok && !a.Disabled && a.allowed(scope)
}

type cliproxyModelList struct {
	known  bool
	byUser map[string][]string
}

// Derive the model pool from AccountsFor, including its unknown/stale
// list rule, not from the provider's union of all accounts' models.
// Share the model-to-account calculation only for identical allowed
// account sets. Model permissions are still applied to every reply.
func cliproxyModelRoutes(p *provider.Provider, scope *quotaScope) cliproxyModelList {
	key := "cliproxy-models\x00" + p.ID
	// The identity already contains expanded account restrictions. Use
	// that exact list as the key, and derive its pool only on a cache miss.
	scoped := scope != nil && len(scope.who.Accounts) > 0
	if scoped {
		key += "\x00" + strings.Join(scope.who.Accounts, "\x00")
	}
	return provider.Held(key, func() cliproxyModelList {
		var excluded func(provider.AccountOn) bool
		if scoped {
			allowed := map[string]bool{}
			for _, a := range cliproxyAccountsIndex().byProvider[p.ID] {
				if !a.Disabled && a.allowed(scope) {
					allowed[strings.ToLower(a.a.User)] = true
				}
			}
			excluded = func(a provider.AccountOn) bool { return !allowed[strings.ToLower(a.Account.User)] }
		}
		out := cliproxyModelList{byUser: map[string][]string{}}
		available := p.Available()
		models := slices.Concat(available, p.ExposedOf(available))
		out.known = len(models) > 0
		seen := map[string]bool{}
		noAPI := p.NoAPI()
		for _, m := range models {
			if seen[m.ID] || noAPI(m.ID) {
				continue
			}
			seen[m.ID] = true
			eligible, _, _ := p.AccountsFor(m.ID, excluded)
			for _, a := range eligible {
				user := strings.ToLower(a.Account.User)
				out.byUser[user] = append(out.byUser[user], m.ID)
			}
		}
		return out
	})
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
	routes := cliproxyModelRoutes(a.p, scope)
	// A missing list is unknown, not a declaration that no model is served.
	if !routes.known {
		writeError(w, provider.Chat, http.StatusServiceUnavailable, "account's models are not known")
		return
	}
	out := []model{}
	for _, id := range routes.byUser[strings.ToLower(a.a.User)] {
		if scope != nil && !modelListed(scope.who, *a.p, id) {
			continue
		}
		out = append(out, model{id}, model{a.p.ID + "/" + id})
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
	if scope != nil && len(scope.who.Accounts) > 0 {
		scope.refs[a.p.ID] = cliproxyAccountsIndex().refs[a.p.ID]
	}
	if q, ok := provider.CachedSubscriptionCard(*a.p, a.a.User); ok && q.Error == "" && q.From == "" &&
		q.Provider == a.p.ID && strings.EqualFold(q.User, a.a.User) && scope.card(q.Provider, q.User) {
		if q.Plan == "" {
			q.Plan = a.a.Plan
		}
		q = cliproxyCurrentQuota(q, now)
		var result any
		switch req.URL {
		case cliproxyCodexUsage:
			result = cliproxyCodex(q)
		case cliproxyCodexCredits:
			result = cliproxyCredits(q.Resets, now)
		case cliproxyClaudeUsage:
			result = cliproxyClaude(q, a.p.ModelIDs())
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

// Match Magpie's elapsed-window semantics for both kept and live cache
// readings. An elapsed relative reset cannot be moved forward by a poll.
func cliproxyCurrentQuota(q provider.SubscriptionQuota, now time.Time) provider.SubscriptionQuota {
	for i, w := range q.Windows {
		if reset := cliproxyReset(q, w); reset != nil && !reset.After(now) {
			q.Windows = slices.Clone(q.Windows)
			for j := i; j < len(q.Windows); j++ {
				w := &q.Windows[j]
				if reset := cliproxyReset(q, *w); reset != nil && !reset.After(now) {
					w.Used, w.ResetsAt, w.ResetSecs = 0, nil, 0
				}
			}
			break
		}
	}
	return q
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

// T3 turns scope names and thread model ids into lowercase tokens with
// punctuation runs replaced by underscores before comparing them.
var cliproxyScopeSeparator = lazyre.New("[^a-z0-9]+")

func cliproxyScopeToken(name string) string {
	return cliproxyScopeSeparator.ReplaceAllString(strings.ToLower(name), "_")
}

func cliproxyClaude(q provider.SubscriptionQuota, aliases map[string]string) any {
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
			add := func(name string) {
				limits = append(limits, map[string]any{"kind": "weekly_scoped", "percent": w.Used, "resets_at": reset,
					"scope": map[string]any{"model": map[string]string{"display_name": name}}})
			}
			add(w.Model)
			// T3 matches a scope by a word in the thread's model name;
			// a custom id may no longer carry its vendor's family.
			scope := cliproxyScopeToken(w.Model)
			var names []string
			for alias, own := range aliases {
				if w.Counts(own) && !strings.Contains(cliproxyScopeToken(alias), scope) {
					names = append(names, alias)
				}
			}
			slices.Sort(names)
			seen := map[string]bool{scope: true}
			for _, name := range names {
				token := cliproxyScopeToken(name)
				if !seen[token] {
					add(name)
					seen[token] = true
				}
			}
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
