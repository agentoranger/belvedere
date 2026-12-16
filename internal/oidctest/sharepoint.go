package oidctest

import (
	"encoding/json"
	"maps"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What the stand-in is of SharePoint: the part of Microsoft Graph that finds
// a site by its address and a list by its name, says what columns a list
// has, and finds, makes and changes the items of a list. A registration
// reaches a site it was given a grant on and no other.

// SitesSelected is the permission of Microsoft Graph that lets a
// registration into the sites it was given a grant on.
const SitesSelected = "Sites.Selected"

// The kinds of column a list of the stand-in has, as Microsoft Graph names
// them.
const (
	TextColumn    = "text"
	MomentColumn  = "dateTime"
	NumberColumn  = "number"
	BooleanColumn = "boolean"
)

// Site is a SharePoint site of the stand-in's tenant.
type Site struct {
	// Host and Path are the site's address as a browser has it: the path is
	// empty for the root site of the host.
	Host, Path string
	// Grant is what the registration was given on the site: nothing, "read"
	// or "write".
	Grant string
	Lists []*SiteList
}

// SiteList is a list of a site. Beside its own columns it has the Title
// every list has.
type SiteList struct {
	Name string
	// Columns are the list's own, by name, each with its kind.
	Columns map[string]string
	// Indexed is true where the Title has an index, and a search by it
	// needs no word of warning.
	Indexed bool

	items []map[string]any
}

// Written is one writing to a list: an item made, or the columns of one
// that were changed.
type Written struct {
	List, Item string
	Made       bool
	Fields     map[string]any
}

// ID is the site's ID, as Microsoft Graph has it: always the same one for
// an address.
func (s *Site) ID() string {
	return s.Host + "," + ObjectID("site:"+s.Host+s.Path) + "," + ObjectID("web:"+s.Host+s.Path)
}

// listID is the ID of the site's list of a name.
func (s *Site) listID(name string) string {
	return ObjectID("list:" + s.Host + s.Path + ":" + strings.ToLower(name))
}

// Writings returns every writing to a list that SharePoint took, in order.
func (p *Provider) Writings() []Written {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := make([]Written, len(p.written))
	for i, w := range p.written {
		list[i] = w
		list[i].Fields = maps.Clone(w.Fields)
	}
	return list
}

// Items returns the items of a list of a site as they are now, each with
// the values of its columns, in the order they were made.
func (p *Provider) Items(site *Site, list string) []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	var items []map[string]any
	for _, l := range site.Lists {
		if strings.EqualFold(l.Name, list) {
			for _, item := range l.items {
				items = append(items, maps.Clone(item))
			}
		}
	}
	return items
}

// sharepoint answers everything that is asked below Graph's sites.
func (p *Provider) sharepoint(w http.ResponseWriter, r *http.Request) {
	p.count("sharepoint")
	if !p.allowed(w, r, SitesSelected) {
		return
	}
	if p.Down {
		refuseGraph(w, http.StatusServiceUnavailable, "serviceNotAvailable", "The service is temporarily unavailable.")
		return
	}
	first, rest, _ := strings.Cut(r.PathValue("rest"), "/")
	var site *Site
	if host, byPath := strings.CutSuffix(first, ":"); byPath || rest == "" {
		// A site by its address: the host alone is its root site, and a path
		// follows the host after a colon.
		path := ""
		if byPath {
			path, rest = "/"+strings.Trim(rest, "/"), ""
		} else {
			host = first
		}
		for _, s := range p.Sites {
			if (strings.EqualFold(s.Host, host) && strings.EqualFold(s.Path, path)) || (!byPath && s.ID() == first) {
				site = s
			}
		}
		if r.Method != http.MethodGet {
			refuseGraph(w, http.StatusMethodNotAllowed, "invalidRequest", "A site is read.")
			return
		}
	} else {
		for _, s := range p.Sites {
			if s.ID() == first {
				site = s
			}
		}
	}
	switch {
	case site == nil:
		refuseGraph(w, http.StatusNotFound, "itemNotFound", "The requested site was not found.")
		return
	case site.Grant == "":
		refuseGraph(w, http.StatusForbidden, "accessDenied", "Access denied.")
		return
	case rest == "":
		answer(w, http.StatusOK, map[string]any{"id": site.ID()})
		return
	}
	parts := strings.Split(rest, "/")
	var list *SiteList
	if parts[0] == "lists" && len(parts) > 1 {
		for _, l := range site.Lists {
			if strings.EqualFold(l.Name, parts[1]) || site.listID(l.Name) == parts[1] {
				list = l
			}
		}
	}
	if list == nil {
		refuseGraph(w, http.StatusNotFound, "itemNotFound", "The specified list was not found.")
		return
	}
	id, parts := site.listID(list.Name), parts[2:]
	what := r.Method + " " + strings.Join(parts, "/")
	switch {
	case what == "GET ":
		answer(w, http.StatusOK, map[string]any{"id": id})
	case what == "GET columns":
		p.columns(w, r, list)
	case what == "GET items":
		p.find(w, r, list)
	case what == "POST items":
		p.write(w, r, site, list, "")
	case r.Method == http.MethodPatch && len(parts) == 3 && parts[0] == "items" && parts[2] == "fields":
		p.write(w, r, site, list, parts[1])
	default:
		refuseGraph(w, http.StatusBadRequest, "invalidRequest", "The request is not one the stand-in knows.")
	}
}

// columns lists a list's columns, a page at a time: the Title, two that
// SharePoint keeps for itself, and the list's own.
func (p *Provider) columns(w http.ResponseWriter, r *http.Request, list *SiteList) {
	all := []map[string]any{
		{"name": "Title", "displayName": "Title", "text": map[string]any{}},
		{"name": "Created", "displayName": "Created", "readOnly": true, "dateTime": map[string]any{}},
		{"name": "Author", "displayName": "Created By", "readOnly": true, "personOrGroup": map[string]any{}},
	}
	for _, name := range slices.Sorted(maps.Keys(list.Columns)) {
		all = append(all, map[string]any{"name": name, "displayName": name, list.Columns[name]: map[string]any{}})
	}
	q := r.URL.Query()
	size := len(all)
	if p.PageSize > 0 {
		size = min(size, p.PageSize)
	}
	from, _ := strconv.Atoi(q.Get("$skiptoken"))
	from = min(max(from, 0), len(all))
	to := min(from+size, len(all))
	page := map[string]any{"value": all[from:to]}
	if to < len(all) {
		q.Set("$skiptoken", strconv.Itoa(to))
		page["@odata.nextLink"] = p.Graph() + r.URL.EscapedPath()[len("/graph"):] + "?" + q.Encode()
	}
	answer(w, http.StatusOK, page)
}

// find lists the items of a list that have a title. A search by a column
// without an index is refused unless the warning that it may fail on a long
// list is accepted.
func (p *Provider) find(w http.ResponseWriter, r *http.Request, list *SiteList) {
	q := r.URL.Query()
	title, quoted := strings.CutPrefix(q.Get("$filter"), "fields/Title eq '")
	title, closed := strings.CutSuffix(title, "'")
	switch {
	case !quoted || !closed || strings.Contains(strings.ReplaceAll(title, "''", ""), "'"):
		refuseGraph(w, http.StatusBadRequest, "invalidRequest", "The stand-in finds items by their title and by nothing else.")
		return
	case !list.Indexed && !strings.Contains(r.Header.Get("Prefer"), "HonorNonIndexedQueriesWarningMayFailRandomly"):
		refuseGraph(w, http.StatusBadRequest, "invalidRequest", "Field 'Title' cannot be referenced in filter or orderby as it is not indexed. Provide the 'Prefer: HonorNonIndexedQueriesWarningMayFailRandomly' header to allow this, but be warned that such queries may fail on large lists.")
		return
	}
	title = strings.ReplaceAll(title, "''", "'")
	most, err := strconv.Atoi(q.Get("$top"))
	if err != nil || most < 1 {
		most = 200
	}
	found := []map[string]any{}
	p.mu.Lock()
	for i, item := range list.items {
		if item["Title"] == title && len(found) < most {
			found = append(found, map[string]any{"id": strconv.Itoa(i + 1)})
		}
	}
	p.mu.Unlock()
	answer(w, http.StatusOK, map[string]any{"value": found})
}

// write makes an item, or changes the columns named of the one with an ID.
// It takes a value of the column's kind, and nothing for a column the list
// does not have.
func (p *Provider) write(w http.ResponseWriter, r *http.Request, site *Site, list *SiteList, item string) {
	if site.Grant != "write" {
		refuseGraph(w, http.StatusForbidden, "accessDenied", "Access denied.")
		return
	}
	var fields map[string]any
	var made struct {
		Fields map[string]any `json:"fields"`
	}
	into := any(&fields)
	if item == "" {
		into = &made
	}
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "application/json" ||
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(into) != nil {
		refuseGraph(w, http.StatusBadRequest, "invalidRequest", "The request body is not JSON.")
		return
	}
	if item == "" {
		fields = made.Fields
	}
	if len(fields) == 0 {
		refuseGraph(w, http.StatusBadRequest, "invalidRequest", "No column is named.")
		return
	}
	for name, value := range fields {
		kind, known := list.Columns[name]
		if name == "Title" {
			kind, known = TextColumn, true
		}
		fits := value == nil
		switch value := value.(type) {
		case string:
			_, err := time.Parse(time.RFC3339, value)
			fits = kind == TextColumn && len(value) <= 255 || kind == MomentColumn && err == nil
		case float64:
			fits = kind == NumberColumn
		case bool:
			fits = kind == BooleanColumn
		}
		switch {
		case !known:
			refuseGraph(w, http.StatusBadRequest, "invalidRequest", "Field '"+name+"' is not recognized.")
			return
		case !fits:
			refuseGraph(w, http.StatusBadRequest, "invalidRequest", "The value of field '"+name+"' is not valid.")
			return
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if item == "" {
		kept := map[string]any{}
		for name, value := range fields {
			if value != nil {
				kept[name] = value
			}
		}
		list.items = append(list.items, kept)
		item = strconv.Itoa(len(list.items))
		p.written = append(p.written, Written{List: list.Name, Item: item, Made: true, Fields: maps.Clone(kept)})
		answer(w, http.StatusCreated, map[string]any{"id": item, "fields": kept})
		return
	}
	n, err := strconv.Atoi(item)
	if err != nil || n < 1 || n > len(list.items) {
		refuseGraph(w, http.StatusNotFound, "itemNotFound", "The specified item was not found.")
		return
	}
	for name, value := range fields {
		if value == nil {
			delete(list.items[n-1], name)
		} else {
			list.items[n-1][name] = value
		}
	}
	p.written = append(p.written, Written{List: list.Name, Item: item, Fields: maps.Clone(fields)})
	answer(w, http.StatusOK, maps.Clone(list.items[n-1]))
}
