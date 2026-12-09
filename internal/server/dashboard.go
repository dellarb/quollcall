// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dellarb/quollcall/protocol"
)

//go:embed web/*
var assets embed.FS

var dashboard = template.Must(template.New("dashboard").Funcs(template.FuncMap{
	"stamp": stamp, "short": func(s string) string { return s[:min(len(s), 12)] },
	"ago": ago, "now": func() int64 { return time.Now().UnixMilli() },
	"json": jsonText, "number": number, "bin": binLabel, "join": strings.Join, "value": metricValue,
	"options": func(values ...string) []string { return values },
	"settings": func(group string, s, d Settings, readOnly bool) []settingsField {
		return settingGroup(group, s, d, readOnly)
	}, "bytes": humanBytes, "route": versionRoute, "share": share, "observed": observed, "pair": func(s, d Settings, inherit, readOnly bool) settingsPair { return settingsPair{s, d, inherit, readOnly} },
	"subscribed": subscribed, "newDestination": newDestination, "alertEvents": func() any { return alertEvents }, "yesno": func(v *bool) string {
		if v == nil {
			return ""
		}
		return strconv.FormatBool(*v)
	},
	"plot": pointPlot, "histogram": countPlot,
}).ParseFS(assets, "web/*.html"))

type dashboardView struct {
	Page, Title, CSRF, Base, Secret, PublicURL string
	Username, LoginError, RedirectURL          string
	OriginUnset                                bool
	ReadOnly                                   bool
	Product                                    Product
	Products                                   []Product
	Global                                     Settings
	Window                                     Window
	Query                                      url.Values
	Labels                                     []string
	Overview                                   Overview
	Metrics                                    []Metric
	Metric                                     MetricReport
	Headlines                                  []MetricReport
	Errors                                     []ErrorSummary
	Installations                              []Installation
	Installation                               Installation
	History                                    []Snapshot
	Feedback                                   []FeedbackItem
	Message                                    FeedbackItem
	Tokens                                     []Token
	Sessions                                   []Session
	Current                                    string
	Prev, Next                                 string
	Ops                                        Operations
	Destinations                               []Destination
	Connectors                                 []alertConnector
	DefaultConnector                           string
	AlertRules                                 productAlertRules
	Deliveries                                 []Delivery
	Summaries                                  []productSummary
	HeadlineEnvs                               []string
	Section                                    string
	SystemSection, SettingsSection             string
	// FeedbackSelect is the status the inbox is filtered to, empty for all. It
	// drives which bulk actions the toolbar offers.
	FeedbackSelect string
}

// productSummary is one row of the products table.
type productSummary struct {
	Product
	Reporting7, Unread int
}

// settingsPair feeds the settings form: values, the defaults they fall back to,
// and whether a blank value inherits (product) or is simply unset (system).
type settingsPair struct {
	S, D     Settings
	Inherit  bool
	ReadOnly bool
}

// observed totals the error increments in a report.
func observed(errors []ErrorSummary) int64 {
	var n int64
	for _, e := range errors {
		n += e.Observed
	}
	return n
}

// share returns part as a percentage of whole, clamped to 0–100.
func share(part, whole int64) float64 {
	if whole <= 0 {
		return 0
	}
	if part <= 0 {
		return 0
	}
	// Any usage at all stays visible as a sliver.
	return min(100, max(.75, 100*float64(part)/float64(whole)))
}

// sections maps detail pages to the product tab they belong under.
var sections = map[string]string{"installation": "installations", "metric": "metrics", "message": "feedback"}

func (a *Admin) html(w http.ResponseWriter, r *http.Request, v dashboardView) error {
	v.CSRF, _ = r.Context().Value(sessionCSRFKey{}).(string)
	v.PublicURL = a.publicURL
	v.OriginUnset = a.origin == ""
	if writable, ok := r.Context().Value(sessionWriteKey{}).(bool); ok {
		v.ReadOnly = !writable
	}
	if v.Product.Slug != "" {
		v.Base = "/products/" + v.Product.Slug
	}
	if v.Query == nil {
		v.Query = url.Values{}
	}
	v.Section = v.Page
	if s, ok := sections[v.Page]; ok {
		v.Section = s
	}
	return renderDashboard(w, http.StatusOK, v)
}

func renderDashboard(w http.ResponseWriter, status int, v dashboardView) error {
	var b bytes.Buffer
	if err := dashboard.ExecuteTemplate(&b, "layout", v); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(b.Bytes())
	return nil
}

func (a *Admin) uiRoutes() {
	register := func(pattern string, f func(http.ResponseWriter, *http.Request) error) {
		a.uiMux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if err := f(w, r); err != nil {
				adminError(w, err, false)
			}
		})
	}
	register("GET /assets/style.css", func(w http.ResponseWriter, r *http.Request) error {
		css, err := assets.ReadFile("web/style.css")
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(css)
		return nil
	})
	register("GET /assets/favicon.svg", func(w http.ResponseWriter, r *http.Request) error {
		icon, err := assets.ReadFile("web/favicon.svg")
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Write(icon)
		return nil
	})
	register("GET /assets/archivo.woff2", func(w http.ResponseWriter, r *http.Request) error {
		font, err := assets.ReadFile("web/archivo.woff2")
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "font/woff2")
		w.Write(font)
		return nil
	})
	register("GET /{$}", func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		products, err := a.store.products(ctx)
		if err != nil {
			return err
		}
		window, err := parseWindow(url.Values{}, a.store.now())
		if err != nil {
			return err
		}
		summaries := make([]productSummary, 0, len(products))
		for _, p := range products {
			settings, err := effective(ctx, a.store.db, p.Settings)
			if err != nil {
				return err
			}
			o, err := a.store.overview(ctx, p.Slug, window, settings)
			if err != nil {
				return err
			}
			summaries = append(summaries, productSummary{Product: p, Reporting7: o.Reporting7, Unread: o.UnreadFeedback})
		}
		return a.html(w, r, dashboardView{Page: "home", Title: "Products", Summaries: summaries})
	})
	register("GET /system", a.systemPage)
	register("GET /system/{section}", a.systemPage)
	register("GET /tokens", func(w http.ResponseWriter, r *http.Request) error {
		tokens, err := a.store.tokens(r.Context())
		if err != nil {
			return err
		}
		return a.html(w, r, dashboardView{Page: "tokens", Title: "API tokens", Tokens: tokens})
	})
	register("GET /sessions", func(w http.ResponseWriter, r *http.Request) error {
		sessions, err := a.store.sessions(r.Context())
		if err != nil {
			return err
		}
		current, _ := r.Context().Value(sessionIDKey{}).(string)
		return a.html(w, r, dashboardView{Page: "sessions", Title: "Sessions", Sessions: sessions, Current: current})
	})
	register("POST /sessions/{id}/revoke", func(w http.ResponseWriter, r *http.Request) error {
		if !protocol.ID.MatchString(r.PathValue("id")) {
			return errInvalid
		}
		if err := a.store.revokeSession(r.Context(), r.PathValue("id")); err != nil {
			return err
		}
		http.Redirect(w, r, "/sessions", http.StatusSeeOther)
		return nil
	})
	register("POST /sessions/revoke-others", func(w http.ResponseWriter, r *http.Request) error {
		current, _ := r.Context().Value(sessionIDKey{}).(string)
		if err := a.store.revokeSessions(r.Context(), current); err != nil {
			return err
		}
		http.Redirect(w, r, "/sessions", http.StatusSeeOther)
		return nil
	})
	register("POST /products", func(w http.ResponseWriter, r *http.Request) error {
		p := Product{Slug: strings.TrimSpace(r.PostForm.Get("slug")), Name: strings.TrimSpace(r.PostForm.Get("name"))}
		if err := a.store.saveProduct(r.Context(), p, true); err != nil {
			return err
		}
		http.Redirect(w, r, "/products/"+p.Slug+"/settings", 303)
		return nil
	})
	register("POST /settings", func(w http.ResponseWriter, r *http.Request) error {
		s, err := settingsForm(r.PostForm)
		if err != nil {
			return err
		}
		if err = a.store.saveDefaults(r.Context(), s); err != nil {
			return err
		}
		http.Redirect(w, r, "/system/defaults", 303)
		return nil
	})
	register("POST /system/redirect", func(w http.ResponseWriter, r *http.Request) error {
		destination := strings.TrimSpace(r.PostForm.Get("url"))
		if destination != "" {
			if _, err := endpointURL(destination); err != nil {
				return err
			}
		}
		if err := a.store.setSetting(r.Context(), "redirect_url", destination); err != nil {
			return err
		}
		http.Redirect(w, r, "/system/redirect", http.StatusSeeOther)
		return nil
	})
	register("POST /backups/settings", a.backupSettingsUpdate)
	register("POST /system/connectors", a.alertConnectorUpdate)
	register("POST /system/connectors/{connector}", a.alertConnectorUpdate)
	register("POST /system/connectors/default", a.defaultAlertConnectorUpdate)
	register("POST /backups/run", func(w http.ResponseWriter, r *http.Request) error {
		if a.maintenance == nil {
			return deny(503, "unavailable")
		}
		a.maintenance.requestBackup()
		http.Redirect(w, r, "/system#backups", 303)
		return nil
	})
	register("POST /tokens", func(w http.ResponseWriter, r *http.Request) error {
		var expiry *int64
		if value := r.PostForm.Get("expires"); value != "" {
			t, err := time.Parse(time.DateOnly, value)
			if err != nil {
				return errInvalid
			}
			expiry = ptr(t.UnixMilli())
		}
		token, err := a.store.createToken(r.Context(), strings.TrimSpace(r.PostForm.Get("name")), r.PostForm.Get("write") == "1", expiry)
		if err != nil {
			return err
		}
		return a.html(w, r, dashboardView{Page: "secret", Title: "API token", Secret: token})
	})
	register("POST /tokens/{id}/revoke", func(w http.ResponseWriter, r *http.Request) error {
		if !protocol.ID.MatchString(r.PathValue("id")) {
			return errInvalid
		}
		if err := a.store.revokeToken(r.Context(), r.PathValue("id")); err != nil {
			return err
		}
		http.Redirect(w, r, "/tokens", 303)
		return nil
	})

	product := func(method, pattern string, f func(http.ResponseWriter, *http.Request, Product) error) {
		register(method+" /products/{product}"+pattern, func(w http.ResponseWriter, r *http.Request) error {
			p, err := a.store.product(r.Context(), r.PathValue("product"))
			if err != nil {
				return err
			}
			return f(w, r, p)
		})
	}
	product("GET", "", a.productPage)
	product("GET", "/{section}", a.productPage)
	product("GET", "/settings/{settingsSection}", a.productPage)
	product("POST", "/settings", func(w http.ResponseWriter, r *http.Request, p Product) error {
		settings, err := settingsForm(r.PostForm)
		if err != nil {
			return err
		}
		p.Name, p.Settings = strings.TrimSpace(r.PostForm.Get("name")), settings
		if err := a.store.saveProduct(r.Context(), p, false); err != nil {
			return err
		}
		http.Redirect(w, r, "/products/"+p.Slug+"/settings", 303)
		return nil
	})
	product("POST", "/delete", func(w http.ResponseWriter, r *http.Request, p Product) error {
		if r.PostForm.Get("confirm") != p.Name {
			return errInvalid
		}
		if err := a.store.deleteProduct(r.Context(), p.Slug); err != nil {
			return err
		}
		http.Redirect(w, r, "/", 303)
		return nil
	})
	product("GET", "/installations/{fingerprint}", a.installationPage)
	product("POST", "/installations/{fingerprint}", a.installationUpdate)
	product("GET", "/metrics/{metric}", a.metricPage)
	product("POST", "/metrics/{metric}", a.metricUpdate)
	product("POST", "/feedback", a.feedbackInboxUpdate)
	product("GET", "/feedback/{id}", a.feedbackPage)
	product("POST", "/feedback/{id}", a.feedbackUpdate)
	product("GET", "/export/{table}", a.export)
	product("POST", "/destinations", a.destinationUpdate)
	product("POST", "/destinations/{destination}", a.destinationUpdate)
	product("POST", "/connector", a.productConnectorUpdate)

}

func (a *Admin) productPage(w http.ResponseWriter, r *http.Request, p Product) error {
	ctx, query := r.Context(), r.URL.Query()
	view := dashboardView{Product: p, Page: r.PathValue("section"), SettingsSection: r.PathValue("settingsSection"), Query: query, Title: p.Name}
	if view.SettingsSection != "" {
		view.Page = "settings"
	}
	page, err := parsePage(query)
	if err != nil {
		return err
	}
	switch view.Page {
	case "":
		view.Page = "overview"
		fallthrough
	case "overview":
		view.Window, err = parseWindow(query, a.store.now())
		if err != nil {
			return err
		}
		view.Labels, err = a.store.labels(ctx, p.Slug)
		if err != nil {
			return err
		}
		settings, err := effective(ctx, a.store.db, p.Settings)
		if err != nil {
			return err
		}
		view.Overview, err = a.store.overview(ctx, p.Slug, view.Window, settings)
		if err != nil {
			return err
		}
		view.Errors, err = a.store.errorsReport(ctx, p.Slug, view.Window, "")
		if err != nil {
			return err
		}
		metrics, err := a.store.metrics(ctx, p.Slug)
		if err != nil {
			return err
		}
		if query.Get("environment") == "" {
			view.HeadlineEnvs = settings.HeadlineEnvs
		}
		for _, m := range metrics {
			if m.Headline && m.Aggregation != "" {
				report, err := a.store.metricReport(ctx, p.Slug, view.Window, settings.HeadlineEnvs, m, Page{})
				if err != nil {
					return err
				}
				view.Headlines = append(view.Headlines, report)
			}
		}
	case "settings":
		if view.SettingsSection != "" && view.SettingsSection != "alerts" && view.SettingsSection != "delete" {
			return deny(http.StatusNotFound, "not_found")
		}
		view.Global, err = a.store.defaults(ctx)
		if err != nil {
			return err
		}
		view.Destinations, err = a.store.destinations(ctx, p.Slug)
		if err != nil {
			return err
		}
		view.Connectors, err = a.store.alertConnectors(ctx)
		if err != nil {
			return err
		}
		for _, connector := range view.Connectors {
			if connector.IsDefault {
				view.DefaultConnector = connector.Name
				break
			}
		}
		view.AlertRules, err = a.store.productAlertRules(ctx, p.Slug)
		if err != nil {
			return err
		}
		view.Deliveries, err = a.store.deliveries(ctx, p.Slug, 0)
	case "installations":
		env := query.Get("environment")
		if env != "" && !protocol.Label.MatchString(env) {
			return errInvalid
		}
		view.Labels, err = a.store.labels(ctx, p.Slug)
		if err != nil {
			return err
		}
		view.Installations, err = a.store.installations(ctx, p.Slug, env, page)
		view.Prev, view.Next = pageLinks(r, page, len(view.Installations))
	case "metrics":
		view.Metrics, err = a.store.metrics(ctx, p.Slug)
	case "errors":
		view.Window, err = parseWindow(query, a.store.now())
		if err != nil {
			return err
		}
		view.Labels, err = a.store.labels(ctx, p.Slug)
		if err != nil {
			return err
		}
		code := query.Get("code")
		if code != "" && !protocol.Name.MatchString(code) {
			return errInvalid
		}
		view.Errors, err = a.store.errorsReport(ctx, p.Slug, view.Window, code)
	case "feedback":
		f, err := feedbackFilter(query)
		if err != nil {
			return err
		}
		view.FeedbackSelect = f.Status
		view.Feedback, err = a.store.feedback(ctx, p.Slug, f, page)
		if err != nil {
			return err
		}
		view.Prev, view.Next = pageLinks(r, page, len(view.Feedback))
	default:
		return deny(404, "not_found")
	}
	if err != nil {
		return err
	}
	return a.html(w, r, view)
}

func (a *Admin) installationPage(w http.ResponseWriter, r *http.Request, p Product) error {
	ctx, fp := r.Context(), r.PathValue("fingerprint")
	page, err := parsePage(r.URL.Query())
	if err != nil || !validFingerprint(fp) {
		return errInvalid
	}
	i, err := a.store.installation(ctx, p.Slug, fp)
	if err != nil {
		return err
	}
	history, err := a.store.history(ctx, p.Slug, fp, page)
	if err != nil {
		return err
	}
	prev, next := pageLinks(r, page, len(history))
	return a.html(w, r, dashboardView{Page: "installation", Title: "Installation", Product: p, Installation: i, History: history, Prev: prev, Next: next})
}

func (a *Admin) installationUpdate(w http.ResponseWriter, r *http.Request, p Product) error {
	ctx, fp := r.Context(), r.PathValue("fingerprint")
	if !validFingerprint(fp) {
		return errInvalid
	}
	switch r.PostForm.Get("op") {
	case "delete":
		if err := a.store.deleteInstallation(ctx, p.Slug, fp); err != nil {
			return err
		}
		http.Redirect(w, r, "/products/"+p.Slug+"/installations", 303)
		return nil
	case "save":
		edit := InstallationEdit{Blocked: ptr(r.PostForm.Get("blocked") == "1"), Excluded: ptr(r.PostForm.Get("excluded") == "1"), Name: ptr(r.PostForm.Get("name")), Note: ptr(r.PostForm.Get("note"))}
		if err := a.store.editInstallation(ctx, p.Slug, fp, edit); err != nil {
			return err
		}
	default:
		return errInvalid
	}
	http.Redirect(w, r, r.URL.Path, 303)
	return nil
}

func (a *Admin) feedbackPage(w http.ResponseWriter, r *http.Request, p Product) error {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		return err
	}
	// Opening a message marks it read for callers who may write; a read-only
	// token only ever renders it.
	if writable, _ := r.Context().Value(sessionWriteKey{}).(bool); writable {
		if _, err := a.store.db.ExecContext(r.Context(), "UPDATE feedback SET status='read' WHERE product=? AND id=? AND status='new'", p.Slug, id); err != nil {
			return err
		}
	}
	f, err := a.store.feedbackItem(r.Context(), p.Slug, id)
	if err != nil {
		return err
	}
	deliveries, err := a.store.deliveries(r.Context(), p.Slug, id)
	if err != nil {
		return err
	}
	return a.html(w, r, dashboardView{Page: "message", Title: "Feedback", Product: p, Message: f, Deliveries: deliveries})
}

var feedbackActionStatus = map[string]string{"read": "read", "unread": "new", "archive": "archived", "unarchive": "read"}

// isInboxPath reports whether target is the inbox of product (optionally with a
// query), so a form cannot bounce the operator to another page after an action.
func isInboxPath(target, product string) bool {
	u, err := url.Parse(target)
	if err != nil || u.Host != "" || u.Fragment != "" {
		return false
	}
	return u.Path == "/products/"+product+"/feedback"
}

// feedbackSelectOps are the statuses a row can be in for a bulk action to
// apply, keyed by the op. "read" only touches unread feedback, so bulk
// archiving from the mixed list leaves archived rows alone.
var feedbackSelectOps = map[string]string{"read": "new", "unread": "read", "archive": "new", "unarchive": "archived"}

func (a *Admin) feedbackInboxUpdate(w http.ResponseWriter, r *http.Request, p Product) error {
	op, next := r.PostForm.Get("op"), r.PostForm.Get("next")
	status, from := feedbackActionStatus[op], feedbackSelectOps[op]
	selected := r.PostForm["id"]
	if status == "" || len(selected) > maxPageLimit || (next != "" && from != next) {
		return errInvalid
	}
	ids := make([]int64, 0, len(selected))
	for _, value := range selected {
		id, err := parseID(value)
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		if err := a.store.setFeedbackStatus(r.Context(), p.Slug, status, from, ids); err != nil {
			return err
		}
	}
	http.Redirect(w, r, r.URL.RequestURI(), http.StatusSeeOther)
	return nil
}

func (a *Admin) feedbackUpdate(w http.ResponseWriter, r *http.Request, p Product) error {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		return err
	}
	ctx := r.Context()
	// Row actions keep the inbox where the operator left it, e.g. on ?status=read.
	back := "/products/" + p.Slug + "/feedback"
	if to := r.PostForm.Get("back"); isInboxPath(to, p.Slug) {
		back = to
	}
	switch r.PostForm.Get("op") {
	case "delete":
		if err := a.store.deleteFeedback(ctx, p.Slug, id); err != nil {
			return err
		}
		http.Redirect(w, r, back, 303)
		return nil
	case "save":
		edit := FeedbackEdit{Priority: ptr(r.PostForm.Get("priority")),
			Tags: ptr(labelsFrom(r.PostForm.Get("tags"))), Notes: ptr(r.PostForm.Get("notes"))}
		if err := a.store.editFeedback(ctx, p.Slug, id, edit); err != nil {
			return err
		}
	case "unread", "archive", "unarchive":
		status := feedbackActionStatus[r.PostForm.Get("op")]
		if err := a.store.editFeedback(ctx, p.Slug, id, FeedbackEdit{Status: &status}); err != nil {
			return err
		}
		http.Redirect(w, r, back, 303)
		return nil
	default:
		return errInvalid
	}
	http.Redirect(w, r, r.URL.Path, 303)
	return nil
}

func (a *Admin) metricPage(w http.ResponseWriter, r *http.Request, p Product) error {
	query := r.URL.Query()
	page, err := parsePage(query)
	if err != nil {
		return err
	}
	window, err := parseWindow(query, a.store.now())
	if err != nil {
		return err
	}
	ctx := r.Context()
	m, err := a.store.metric(ctx, p.Slug, r.PathValue("metric"))
	if err != nil {
		return err
	}
	labels, err := a.store.labels(ctx, p.Slug)
	if err != nil {
		return err
	}
	report, err := a.store.metricReport(ctx, p.Slug, window, nil, m, page)
	if err != nil {
		return err
	}
	prev, next := pageLinks(r, page, len(report.History))
	return a.html(w, r, dashboardView{Page: "metric", Title: m.Name, Product: p, Window: window, Query: query, Metric: report, Labels: labels, Prev: prev, Next: next})
}

func (a *Admin) metricUpdate(w http.ResponseWriter, r *http.Request, p Product) error {
	f := r.PostForm
	m := Metric{Name: r.PathValue("metric"), Kind: f.Get("kind"), DisplayName: f.Get("display_name"), Enabled: f.Get("enabled") == "1",
		Headline: f.Get("headline") == "1", Persistent: f.Get("persistent") == "1", Format: f.Get("format"), Chart: f.Get("chart"),
		Aggregation: f.Get("aggregation"), Categories: labelsFrom(f.Get("categories"))}
	if m.Name == "_allowlist" {
		m = Metric{Name: strings.TrimSpace(f.Get("name")), Kind: "category", Enabled: true, Format: "number", Chart: "distribution", Categories: m.Categories}
	}
	if err := a.store.saveMetric(r.Context(), p.Slug, m); err != nil {
		return err
	}
	http.Redirect(w, r, "/products/"+p.Slug+"/metrics/"+m.Name, 303)
	return nil
}

func pageLinks(r *http.Request, p Page, n int) (prev, next string) {
	q := r.URL.Query()
	makeLink := func(at int) string { q.Set("offset", strconv.Itoa(at)); return r.URL.Path + "?" + q.Encode() }
	if p.Offset > 0 {
		prev = makeLink(max(0, p.Offset-p.Limit))
	}
	if n == p.Limit && p.Offset+p.Limit <= 100_000 {
		next = makeLink(p.Offset + p.Limit)
	}
	return
}

type settingsField struct {
	Key, Label, Value, Default, Group, Unit string
	Min, Max                                int
	ReadOnly                                bool
}

func settingFields(s Settings) []settingsField {
	values := []*int{s.Proof, s.TelemetryRate, s.FeedbackRate, s.NewIPRate, s.FeedbackIPRate, s.TelemetryDays, s.IdentityDays, s.FeedbackDays, s.InactiveDays}
	fields := []settingsField{
		{Key: "proof", Label: "Proof of work", Unit: "bits", Group: "limits", Min: 0, Max: 26},
		{Key: "telemetry_rate", Label: "Reports per installation", Unit: "/ hour", Group: "limits", Min: 1, Max: 60},
		{Key: "feedback_rate", Label: "Feedback per installation", Unit: "/ hour", Group: "limits", Min: 1, Max: 60},
		{Key: "registration_ip_rate", Label: "New installations per IP", Unit: "/ hour", Group: "limits", Min: 1, Max: 60},
		{Key: "feedback_ip_rate", Label: "Feedback per IP", Unit: "/ hour", Group: "limits", Min: 1, Max: 60},
		{Key: "telemetry_days", Label: "Keep telemetry", Unit: "days", Group: "retention", Min: 1, Max: 730},
		{Key: "identity_days", Label: "Keep installations", Unit: "days", Group: "retention", Min: 1, Max: 730},
		{Key: "feedback_days", Label: "Keep feedback", Unit: "days", Group: "retention", Min: 1, Max: 730},
		{Key: "inactive_days", Label: "Stopped reporting after", Unit: "days", Group: "retention", Min: 1, Max: 365},
	}
	for i, v := range values {
		if v != nil {
			fields[i].Value = strconv.Itoa(*v)
		}
	}
	return fields
}

// settingGroup returns one group of fields, each showing the inherited default
// as its placeholder. readOnly disables the inputs.
func settingGroup(group string, s, defaults Settings, readOnly bool) []settingsField {
	var out []settingsField
	inherited := settingFields(defaults)
	for i, f := range settingFields(s) {
		if f.Group == group {
			f.Default, f.ReadOnly = inherited[i].Value, readOnly
			out = append(out, f)
		}
	}
	return out
}

func labelsFrom(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' })
}

func settingsForm(values url.Values) (Settings, error) {
	var s Settings
	// HTML fields share the typed representation and bounds used by the API.
	input := map[string]any{}
	for _, f := range settingFields(s) {
		if raw := values.Get(f.Key); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < f.Min || n > f.Max {
				return s, errInvalid
			}
			input[f.Key] = n
		}
	}
	for _, key := range []string{"telemetry", "feedback"} {
		if raw := values.Get(key); raw != "" {
			if !in(raw, "true", "false") {
				return s, errInvalid
			}
			input[key] = raw == "true"
		}
	}
	for _, key := range []string{"headline_environments", "feedback_types"} {
		if labels := labelsFrom(values.Get(key)); len(labels) > 0 {
			input[key] = labels
		}
	}
	if err := json.Unmarshal([]byte(jsonText(input)), &s); err != nil {
		return s, errInvalid
	}
	return s, nil
}

func (a *Admin) export(w http.ResponseWriter, r *http.Request, p Product) error {
	page, err := parsePage(r.URL.Query())
	if err != nil {
		return err
	}
	table := r.PathValue("table")
	var header []string
	var rows [][]string
	switch table {
	case "installations":
		env := r.URL.Query().Get("environment")
		if env != "" && !protocol.Label.MatchString(env) {
			return errInvalid
		}
		items, err := a.store.installations(r.Context(), p.Slug, env, page)
		if err != nil {
			return err
		}
		header = []string{"fingerprint", "name", "version", "environment", "platform", "first_telemetry_utc", "last_telemetry_utc", "blocked", "excluded"}
		for _, x := range items {
			rows = append(rows, []string{x.Fingerprint, x.Name, x.Version, x.Environment, x.Platform, stamp(x.FirstTelemetry), stamp(x.LastTelemetry), strconv.FormatBool(x.Blocked), strconv.FormatBool(x.Excluded)})
		}
	case "feedback":
		filter, err := feedbackFilter(r.URL.Query())
		if err != nil {
			return err
		}
		items, err := a.store.feedback(r.Context(), p.Slug, filter, page)
		if err != nil {
			return err
		}
		header = []string{"id", "type", "received_utc", "subject", "message", "reply_email", "status", "priority", "tags", "notes"}
		for _, f := range items {
			rows = append(rows, []string{strconv.FormatInt(f.ID, 10), f.Type, stamp(f.Received), f.Subject, f.Message, f.ReplyEmail, f.Status, f.Priority, strings.Join(f.Tags, ","), f.Notes})
		}
	case "metrics":
		items, err := a.store.metrics(r.Context(), p.Slug)
		if err != nil {
			return err
		}
		header = []string{"name", "kind", "display_name", "first_seen_utc", "last_seen_utc", "aggregation"}
		for _, m := range items {
			rows = append(rows, []string{m.Name, m.Kind, m.DisplayName, stamp(m.First), stamp(m.Last), m.Aggregation})
		}
	default:
		return deny(404, "not_found")
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", p.Slug+"-"+table+".csv"))
	out := csv.NewWriter(w)
	out.Write(header)
	for _, row := range rows {
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		out.Write(row)
	}
	out.Flush()
	return nil
}

func stamp(v any) string {
	ms := millis(v)
	if ms == 0 {
		return "—"
	}
	return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04Z")
}

// millis reads a millisecond timestamp held as int64 or *int64; 0 means unset.
func millis(v any) int64 {
	switch t := v.(type) {
	case int64:
		return t
	case *int64:
		if t != nil {
			return *t
		}
	}
	return 0
}

// ago renders how long before now a millisecond timestamp fell, for example
// "3m ago". It returns an empty string when there is no timestamp.
func ago(v any) string {
	ms := millis(v)
	if ms == 0 {
		return ""
	}
	d := time.Since(time.UnixMilli(ms))
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func metricValue(m Measure, definition Metric) string {
	if m.Category != nil {
		return *m.Category
	}
	if m.Number == nil {
		return "—"
	}
	if definition.Kind == "boolean" && definition.Aggregation != "percentage" {
		return strconv.FormatBool(*m.Number != 0)
	}
	x := *m.Number
	switch {
	case definition.Format == "percentage" || definition.Aggregation == "percentage":
		return fmt.Sprintf("%.4g%%", x)
	case definition.Format == "duration":
		return fmt.Sprintf("%.4g s", x)
	case definition.Format == "bytes":
		unit := "B"
		for _, next := range []string{"KiB", "MiB", "GiB", "TiB", "PiB"} {
			if x < 1024 && x > -1024 {
				break
			}
			x /= 1024
			unit = next
		}
		return fmt.Sprintf("%.4g %s", x, unit)
	default:
		return grouped(x)
	}
}

// grouped formats a number for reading: whole numbers get thousands
// separators (44,700); anything else keeps six significant digits.
func grouped(x float64) string {
	if x != math.Trunc(x) || math.Abs(x) >= 1e15 {
		return fmt.Sprintf("%.6g", x)
	}
	digits := strconv.FormatInt(int64(math.Abs(x)), 10)
	var b strings.Builder
	if x < 0 {
		b.WriteByte('-')
	}
	for i, d := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(d)
	}
	return b.String()
}

// binLabel formats a numeric distribution bucket ("1.593e+08 – 2.861e+08")
// in the metric's own units; other labels pass through.
func binLabel(label string, m Metric) string {
	parts := strings.Split(label, " – ")
	out := make([]string, len(parts))
	for i, p := range parts {
		x, err := strconv.ParseFloat(p, 64)
		if err != nil || m.Kind != "number" {
			return label
		}
		out[i] = metricValue(Measure{Number: &x}, Metric{Kind: m.Kind, Format: m.Format})
	}
	return strings.Join(out, " – ")
}

// number formats an optional or untyped value for a table cell.
func number(v any) string {
	switch n := v.(type) {
	case *float64:
		if n == nil {
			return "—"
		}
		return grouped(*n)
	case float64:
		return grouped(n)
	case int64:
		return grouped(float64(n))
	case bool:
		return strconv.FormatBool(n)
	}
	return fmt.Sprint(v)
}
