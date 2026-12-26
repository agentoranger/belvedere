package m365

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// SitesSelected is the Graph permission that grants access only to sites
// granted individually. The visitor log uses it with a write grant on one
// site.
const SitesSelected = "Sites.Selected"

// unindexed is the Prefer header Graph requires to filter on a column with no
// index. The guide indexes the column; a list without one works until it
// grows large.
const unindexed = "HonorNonIndexedQueriesWarningMayFailRandomly"

// List identifies a SharePoint list by its Graph site ID and list ID.
type List struct {
	Site string `json:"site"`
	ID   string `json:"id"`
}

// Column is a list column's internal (not display) name and its type, which
// is empty for any type other than the four below.
type Column struct {
	Name, Kind string
}

// The column types, as Microsoft Graph names them.
const (
	Text    = "text"
	Moment  = "dateTime"
	Number  = "number"
	Boolean = "boolean"
)

// part reports whether an ID can be used in a URL path without escaping.
func part(id string) bool {
	return id != "" && !strings.ContainsAny(id, "/\\?#% ")
}

func (l List) address() (string, error) {
	if !part(l.Site) || !part(l.ID) {
		return "", &Refused{Status: http.StatusBadRequest, Code: "not_a_list", Detail: "A site ID and a list ID are required"}
	}
	return "/sites/" + l.Site + "/lists/" + l.ID, nil
}

// FindList finds a list by its site URL (as shown in a browser) and its
// name, and returns it with its columns. Graph rejects a site on which the
// registration has no grant.
func (s *Service) FindList(ctx context.Context, address, name string) (List, []Column, error) {
	site, err := url.Parse(strings.TrimSpace(address))
	if err != nil || site.Scheme != "https" || site.Hostname() == "" || site.Port() != "" || site.RawQuery != "" || site.Fragment != "" || site.User != nil {
		return List{}, nil, &Refused{Status: http.StatusBadRequest, Code: "not_a_site", Detail: "Site URL must contain only https://, a hostname, and a path: no port, query (?), or fragment (#)"}
	}
	if name = strings.TrimSpace(name); name == "" || strings.ContainsAny(name, "/\\?#%") {
		return List{}, nil, &Refused{Status: http.StatusBadRequest, Code: "not_a_list", Detail: `List name is required and must not contain / \ ? # or %`}
	}
	// The root site is addressed by its host name, and a subsite by its
	// path after a colon.
	target := "/sites/" + site.Hostname()
	if path := strings.Trim(site.EscapedPath(), "/"); path != "" {
		target += ":/" + path
	}
	var found struct {
		ID string `json:"id"`
	}
	if err := s.graph(ctx, http.MethodGet, target+"?$select=id", nil, &found); err != nil {
		return List{}, nil, err
	}
	list := List{Site: found.ID}
	if !part(list.Site) {
		return List{}, nil, unavailable(errors.New("a site without an ID"))
	}
	found.ID = ""
	if err := s.graph(ctx, http.MethodGet, "/sites/"+list.Site+"/lists/"+url.PathEscape(name)+"?$select=id", nil, &found); err != nil {
		return List{}, nil, err
	}
	if list.ID = found.ID; !part(list.ID) {
		return List{}, nil, unavailable(errors.New("a list without an ID"))
	}
	var columns []Column
	next := "/sites/" + list.Site + "/lists/" + list.ID + "/columns"
	for pages := 0; next != ""; pages++ {
		if pages == maxPages {
			return List{}, nil, unavailable(errors.New("a list of columns has too many pages"))
		}
		var page struct {
			Value []struct {
				Name    string    `json:"name"`
				Text    *struct{} `json:"text"`
				Moment  *struct{} `json:"dateTime"`
				Number  *struct{} `json:"number"`
				Boolean *struct{} `json:"boolean"`
			} `json:"value"`
			Next string `json:"@odata.nextLink"`
		}
		if err := s.graph(ctx, http.MethodGet, next, nil, &page); err != nil {
			return List{}, nil, err
		}
		for _, c := range page.Value {
			column := Column{Name: c.Name}
			switch {
			case c.Text != nil:
				column.Kind = Text
			case c.Moment != nil:
				column.Kind = Moment
			case c.Number != nil:
				column.Kind = Number
			case c.Boolean != nil:
				column.Kind = Boolean
			}
			columns = append(columns, column)
		}
		next = page.Next
	}
	return list, columns, nil
}

// ListItem returns the ID of the list item with the given title, or "" if
// there is none, and whether that item has a value in the named column.
func (s *Service) ListItem(ctx context.Context, list List, title, column string) (string, bool, error) {
	address, err := list.address()
	if err != nil {
		return "", false, err
	}
	var page struct {
		Value []struct {
			ID     string         `json:"id"`
			Fields map[string]any `json:"fields"`
		} `json:"value"`
	}
	filter := "fields/Title eq '" + strings.ReplaceAll(title, "'", "''") + "'"
	query := "/items?$expand=fields($select=" + column + ")&$top=1&$filter=" + url.QueryEscape(filter)
	if err := s.graph(ctx, http.MethodGet, address+query, nil, &page, "Prefer", unindexed); err != nil {
		return "", false, err
	}
	if len(page.Value) == 0 {
		return "", false, nil
	}
	item := page.Value[0]
	if !part(item.ID) {
		return "", false, unavailable(errors.New("an item without an ID"))
	}
	return item.ID, item.Fields[column] != nil, nil
}

// AddListItem adds an item with the given values, keyed by column name.
func (s *Service) AddListItem(ctx context.Context, list List, fields map[string]any) error {
	address, err := list.address()
	if err != nil {
		return err
	}
	return s.graph(ctx, http.MethodPost, address+"/items", map[string]any{"fields": fields}, nil)
}

// SetListItem updates the named columns of one item and leaves the other
// columns unchanged. A column set to nil is cleared.
func (s *Service) SetListItem(ctx context.Context, list List, item string, fields map[string]any) error {
	address, err := list.address()
	if err != nil {
		return err
	}
	if !part(item) {
		return &Refused{Status: http.StatusBadRequest, Code: "not_an_item", Detail: "An item ID is required"}
	}
	return s.graph(ctx, http.MethodPatch, address+"/items/"+item+"/fields", fields, nil)
}
