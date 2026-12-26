package m365

import (
	"errors"
	"slices"
	"testing"

	"github.com/agentoranger/belvedere/internal/oidctest"
)

// All of it works with only a write grant on the one site.
func TestFindListAndWriteListItems(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, true)
	f.provider.Permissions = []string{SitesSelected}
	visitors := &oidctest.SiteList{Name: "Visitor Log", Columns: map[string]string{
		"VisitState": oidctest.TextColumn, "CheckedIn": oidctest.MomentColumn, "KioskID": oidctest.NumberColumn, "DetailsPurged": oidctest.BooleanColumn, "Notes": "note",
	}}
	desk := &oidctest.Site{Host: "example.sharepoint.com", Path: "/sites/Front Desk", Grant: "write", Lists: []*oidctest.SiteList{visitors}}
	root := &oidctest.Site{Host: "example.sharepoint.com", Grant: "read", Lists: []*oidctest.SiteList{{Name: "Visitor Log"}}}
	other := &oidctest.Site{Host: "example.sharepoint.com", Path: "/sites/hr", Lists: []*oidctest.SiteList{{Name: "Visitor Log"}}}
	f.provider.Sites = []*oidctest.Site{desk, root, other}
	// Graph returns the columns in pages.
	f.provider.PageSize = 3

	list, columns, err := f.service.FindList(ctx, " https://example.sharepoint.com/sites/Front%20Desk/ ", " visitor log ")
	if err != nil {
		t.Fatal(err)
	}
	if list.Site != desk.ID() || list.ID == "" {
		t.Errorf("FindList returned %+v, want the ID of the Front Desk site and a list ID", list)
	}
	for _, want := range []Column{{"Title", Text}, {"VisitState", Text}, {"CheckedIn", Moment}, {"KioskID", Number}, {"DetailsPurged", Boolean}, {"Notes", ""}, {"Author", ""}} {
		if !slices.Contains(columns, want) {
			t.Errorf("the columns FindList returned lack %+v: got %+v", want, columns)
		}
	}
	if at, _, err := f.service.FindList(ctx, "https://example.sharepoint.com", "Visitor Log"); err != nil || at.Site != root.ID() || at == list {
		t.Errorf("FindList on the root site: %+v, error %v; want the root site's list, not the Front Desk list", at, err)
	}

	// An item is looked up by its title, which may contain a quote.
	const title = "01JD's-visit"
	if item, _, err := f.service.ListItem(ctx, list, title, "VisitState"); err != nil || item != "" {
		t.Fatalf("ListItem for a title that has no item: ID %q, error %v; want \"\" and no error", item, err)
	}
	made := map[string]any{"Title": title, "VisitState": "open", "CheckedIn": "2026-12-10T17:00:00Z", "KioskID": 7, "DetailsPurged": false}
	if err := f.service.AddListItem(ctx, list, made); err != nil {
		t.Fatal(err)
	}
	if err := f.service.AddListItem(ctx, list, map[string]any{"Title": "another"}); err != nil {
		t.Fatal(err)
	}
	item, state, err := f.service.ListItem(ctx, list, title, "VisitState")
	if err != nil || item != "1" || state != "open" {
		t.Fatalf("ListItem for the created item: ID %q, VisitState %q, error %v; want \"1\" and \"open\"", item, state, err)
	}
	if err := f.service.SetListItem(ctx, list, item, map[string]any{"VisitState": "checked out", "CheckedIn": nil, "DetailsPurged": true}); err != nil {
		t.Fatal(err)
	}
	if again, state, err := f.service.ListItem(ctx, list, title, "VisitState"); err != nil || again != item || state != "checked out" {
		t.Errorf("ListItem after the item was updated: ID %q, VisitState %q, error %v; want the same ID and \"checked out\"", again, state, err)
	}
	if other, state, err := f.service.ListItem(ctx, list, "another", "VisitState"); err != nil || other != "2" || state != "" {
		t.Errorf("ListItem for the item without a value in the column: ID %q, VisitState %q, error %v; want \"2\" and \"\"", other, state, err)
	}
	items := f.provider.Items(desk, "Visitor Log")
	if len(items) != 2 || len(items[0]) != 4 || items[0]["Title"] != title || items[0]["VisitState"] != "checked out" || items[0]["KioskID"] != float64(7) || items[0]["DetailsPurged"] != true {
		t.Errorf("items in the list after the update: %+v, want 2, the first with 4 fields and the updated values", items)
	}
	if wrote := f.provider.Writings(); len(wrote) != 3 || !wrote[0].Made || wrote[2].Made || wrote[2].Item != "1" || len(wrote[2].Fields) != 3 {
		t.Errorf("writes SharePoint received: %+v, want 3, the first a creation and the last an update of item 1 with 3 fields", wrote)
	}

	// A request SharePoint rejects returns SharePoint's own error code.
	for name, call := range map[string]func() error{
		"a column that the list does not have": func() error { return f.service.SetListItem(ctx, list, item, map[string]any{"Company": "Acme"}) },
		"a value of the wrong type":            func() error { return f.service.SetListItem(ctx, list, item, map[string]any{"KioskID": "seven"}) },
	} {
		if err := call(); refused(err) != "invalidRequest" {
			t.Errorf("SetListItem with %s: error %v, want invalidRequest", name, err)
		}
	}
	if r, ok := errors.AsType[*Refused](f.service.SetListItem(ctx, list, "9", map[string]any{"VisitState": "open"})); !ok || r.Status != 404 {
		t.Errorf("SetListItem for an item that does not exist: rejection %+v, want status 404", r)
	}
	for name, find := range map[string][2]string{
		"a site without a grant":   {"https://example.sharepoint.com/sites/hr", "Visitor Log"},
		"a site that is not there": {"https://example.sharepoint.com/sites/nowhere", "Visitor Log"},
		"a list that is not there": {"https://example.sharepoint.com/sites/Front%20Desk", "Guests"},
	} {
		_, _, err := f.service.FindList(ctx, find[0], find[1])
		if r, ok := errors.AsType[*Refused](err); !ok || (r.Status != 404 && r.Status != 403) || (name == "a site without a grant") != (r.Status == 403) {
			t.Errorf("FindList for %s: error %v, want a rejection with status 403 for the site without a grant and 404 otherwise", name, err)
		}
	}
	// A read grant does not allow writes.
	read, _, err := f.service.FindList(ctx, "https://example.sharepoint.com", "Visitor Log")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.service.AddListItem(ctx, read, map[string]any{"Title": "x"}); refused(err) != "accessDenied" {
		t.Errorf("AddListItem on a site with only a read grant: error %v, want accessDenied", err)
	}
	// Without the permission, no site is accessible.
	f.provider.Permissions = nil
	f.service.forget()
	if _, _, err := f.service.FindList(ctx, "https://example.sharepoint.com", "Visitor Log"); refused(err) != "Authorization_RequestDenied" {
		t.Errorf("FindList without the Sites.Selected permission: error %v, want Authorization_RequestDenied", err)
	}
	f.provider.Permissions = []string{SitesSelected}
	f.service.forget()

	// An invalid site, list or item is rejected without a request to
	// SharePoint.
	asked := f.provider.Asked("sharepoint")
	for name, address := range map[string]string{
		"no scheme": "example.sharepoint.com/sites/desk", "http instead of https": "http://example.sharepoint.com", "a port": "https://example.sharepoint.com:8443",
		"a query": "https://example.sharepoint.com/sites/desk?web=1", "empty": "",
		"a fragment": "https://example.sharepoint.com/sites/desk#top", "a user name": "https://someone@example.sharepoint.com/sites/desk",
	} {
		if _, _, err := f.service.FindList(ctx, address, "Visitor Log"); refused(err) != "not_a_site" {
			t.Errorf("FindList for an invalid site URL (%s): error %v, want not_a_site", name, err)
		}
	}
	for _, name := range []string{"", "Lists/Visitor Log", "a?b"} {
		if _, _, err := f.service.FindList(ctx, "https://example.sharepoint.com", name); refused(err) != "not_a_list" {
			t.Errorf("FindList for the invalid list name %q: error %v, want not_a_list", name, err)
		}
	}
	if _, _, err := f.service.ListItem(ctx, List{Site: list.Site}, title, "VisitState"); refused(err) != "not_a_list" {
		t.Errorf("ListItem for a list without a list ID: error %v, want not_a_list", err)
	}
	if err := f.service.SetListItem(ctx, list, "1/fields", nil); refused(err) != "not_an_item" {
		t.Errorf("SetListItem for an item ID that contains a path: error %v, want not_an_item", err)
	}
	if now := f.provider.Asked("sharepoint"); now != asked {
		t.Errorf("the invalid sites, lists and items sent %d requests to SharePoint, want 0", now-asked)
	}

	// An unreachable SharePoint is unavailable, not a rejection.
	f.provider.Down = true
	if _, _, err := f.service.ListItem(ctx, list, title, "VisitState"); !errors.Is(err, ErrUnavailable) || refused(err) != "" {
		t.Errorf("ListItem while SharePoint is unreachable: error %v, want ErrUnavailable and not a rejection", err)
	}
}
