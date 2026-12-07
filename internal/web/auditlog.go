package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"athena/internal/audit"
)

const (
	auditPageSize = 50
	auditTimeFmt  = "2006-01-02 15:04:05 UTC"
)

// areaOrder and areaLabels drive the area dropdown (map order is random).
var areaOrder = []string{"auth", "system", "projects", "secrets", "tokens", "consumers"}

var areaLabels = map[string]string{
	"auth": "Auth", "system": "System", "projects": "Projects & environments",
	"secrets": "Secrets", "tokens": "Tokens", "consumers": "Consumers",
}

type auditRow struct {
	When, Who, Event, Target, IP string
	Meta                         string // compact "k=v · k=v" rendering of Meta
	Failure                      bool
}

type areaOption struct{ Value, Label string }

type auditPage struct {
	Rows             []auditRow
	Projects         []string
	Areas            []areaOption
	Project, Area    string
	PrevURL, NextURL string
}

func auditWho(r audit.Record) string {
	switch r.ActorType {
	case audit.ActorAdmin:
		return "you"
	case audit.ActorToken:
		return "token " + r.ActorLabel
	case audit.ActorCLI:
		return "cli"
	}
	return "unknown"
}

func auditTarget(r audit.Record) string {
	switch {
	case r.Project != "" && r.Environment != "":
		return r.Project + " / " + r.Environment
	case r.Project != "":
		return r.Project
	}
	return "—"
}

// auditMetaMaxValue caps each rendered Meta value (in runes).
const auditMetaMaxValue = 80

func metaValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case []any:
		parts := make([]string, len(x))
		for i, el := range x {
			parts[i] = metaValue(el)
		}
		return strings.Join(parts, ", ")
	case []string:
		return strings.Join(x, ", ")
	case map[string]any:
		if b, err := json.Marshal(x); err == nil {
			return string(b)
		}
	}
	return fmt.Sprint(v)
}

// auditMeta renders Meta as sorted key=value pairs. Meta never holds secret
// values by construction; html/template escapes the result.
func auditMeta(m map[string]any) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := []rune(metaValue(m[k]))
		if len(v) > auditMetaMaxValue {
			v = append(v[:auditMetaMaxValue-1], '…')
		}
		parts = append(parts, k+"="+string(v))
	}
	return strings.Join(parts, " · ")
}

func auditURL(project, area string, page int) string {
	q := url.Values{}
	if project != "" {
		q.Set("project", project)
	}
	if area != "" {
		q.Set("area", area)
	}
	if page > 1 {
		q.Set("page", strconv.Itoa(page))
	}
	if len(q) == 0 {
		return "/audit"
	}
	return "/audit?" + q.Encode()
}

func (s *server) auditLog(w http.ResponseWriter, r *http.Request) {
	projects, err := s.app.Audit.Projects(r.Context())
	if err != nil {
		serverError(w, "audit log", err)
		return
	}
	project := r.URL.Query().Get("project")
	if !slices.Contains(projects, project) {
		project = ""
	}
	area := r.URL.Query().Get("area")
	if _, ok := audit.Areas[area]; !ok {
		area = ""
	}
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 {
		page = 1
	}

	recs, total, err := s.app.Audit.List(r.Context(), audit.Filter{
		Project: project, Area: area, Limit: auditPageSize, Offset: (page - 1) * auditPageSize,
	})
	if err != nil {
		serverError(w, "audit log", err)
		return
	}
	data := auditPage{Projects: projects, Project: project, Area: area}
	for _, a := range areaOrder {
		data.Areas = append(data.Areas, areaOption{a, areaLabels[a]})
	}
	for _, rec := range recs {
		ev := rec.Event
		if rec.Detail != "" {
			ev += " " + rec.Detail
		}
		data.Rows = append(data.Rows, auditRow{
			When: rec.TS.UTC().Format(auditTimeFmt), Who: auditWho(rec), Event: ev,
			Target: auditTarget(rec), IP: rec.IP, Failure: audit.IsFailure(rec.Event), Meta: auditMeta(rec.Meta),
		})
	}
	if page > 1 {
		data.PrevURL = auditURL(project, area, page-1)
	}
	if page*auditPageSize < total {
		data.NextURL = auditURL(project, area, page+1)
	}
	s.render(w, r, http.StatusOK, "audit", data)
}

func (s *server) registerAuditRoutes(mux *http.ServeMux) {
	s.handle(mux, "GET /audit", s.auditLog)
}
