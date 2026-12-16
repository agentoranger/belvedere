package m365

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// SitesSelected is the permission of Microsoft Graph that by itself reaches
// nothing: it lets a registration into the sites it was given a grant on,
// one by one. The visitor log takes it, with a grant to write on one site.
const SitesSelected = "Sites.Selected"

// unindexed is what Microsoft Graph wants to hear before it looks through a
// list by a column that has no index. The guide gives the column its index,
// and a list that was made without one works until it is long.
const unindexed = "HonorNonIndexedQueriesWarningMayFailRandomly"

// List is one list of one SharePoint site, by the IDs Microsoft Graph has
// for the two.
type List struct {
	Site string `json:"site"`
	ID   string `json:"id"`
}

// Column is a column of a list: its name, which is not the heading a person
// reads, and the kind of value it holds, which is empty for a kind that is
// none of the four below.
type Column struct {
	Name, Kind string
}

// The kinds of column, as Microsoft Graph names them.
const (
	Text    = "text"
	Moment  = "dateTime"
	Number  = "number"
	Boolean = "boolean"
)

// part reports whether an ID can stand in an address as it is.
func part(id string) bool {
	return id != "" && !strings.ContainsAny(id, "/\\?#% ")
}

func (l List) address() (string, error) {
	if !part(l.Site) || !part(l.ID) {
		return "", &Refused{Status: http.StatusBadRequest, Code: "not_a_list", Detail: "a list is named by the IDs of its site and of itself"}
	}
	return "/sites/" + l.Site + "/lists/" + l.ID, nil
}

// FindList finds a list by the address of its site, as a browser shows it,
// and by its name, and returns it with its columns. A site the registration
// has no grant on is refused.
func (s *Service) FindList(ctx context.Context, address, name string) (List, []Column, error) {
	site, err := url.Parse(strings.TrimSpace(address))
	if err != nil || site.Scheme != "https" || site.Hostname() == "" || site.Port() != "" || site.RawQuery != "" || site.Fragment != "" || site.User != nil {
		return List{}, nil, &Refused{Status: http.StatusBadRequest, Code: "not_a_site", Detail: "a site is named by its address, which starts with https://"}
	}
	if name = strings.TrimSpace(name); name == "" || strings.ContainsAny(name, "/\\?#%") {
		return List{}, nil, &Refused{Status: http.StatusBadRequest, Code: "not_a_list", Detail: "a list is named by its name"}
	}
	// The root site is asked for by its host, and a site below it by its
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
			return List{}, nil, unavailable(errors.New("a list of columns that does not end"))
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

// ListItem finds the item of a list that has a title, and returns its ID,
// or nothing where the list has no item of that title.
func (s *Service) ListItem(ctx context.Context, list List, title string) (string, error) {
	address, err := list.address()
	if err != nil {
		return "", err
	}
	var page struct {
		Value []struct {
			ID string `json:"id"`
		} `json:"value"`
	}
	filter := "fields/Title eq '" + strings.ReplaceAll(title, "'", "''") + "'"
	if err := s.graph(ctx, http.MethodGet, address+"/items?$select=id&$top=1&$filter="+url.QueryEscape(filter), nil, &page, "Prefer", unindexed); err != nil {
		return "", err
	}
	if len(page.Value) == 0 {
		return "", nil
	}
	if !part(page.Value[0].ID) {
		return "", unavailable(errors.New("an item without an ID"))
	}
	return page.Value[0].ID, nil
}

// AddListItem adds an item with the values of its columns, by their names.
func (s *Service) AddListItem(ctx context.Context, list List, fields map[string]any) error {
	address, err := list.address()
	if err != nil {
		return err
	}
	return s.graph(ctx, http.MethodPost, address+"/items", map[string]any{"fields": fields}, nil)
}

// SetListItem changes the columns named of one item, and leaves its others.
// A column that is given nil is emptied.
func (s *Service) SetListItem(ctx context.Context, list List, item string, fields map[string]any) error {
	address, err := list.address()
	if err != nil {
		return err
	}
	if !part(item) {
		return &Refused{Status: http.StatusBadRequest, Code: "not_an_item", Detail: "an item is named by its ID"}
	}
	return s.graph(ctx, http.MethodPatch, address+"/items/"+item+"/fields", fields, nil)
}
