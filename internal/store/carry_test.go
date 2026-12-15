package store

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// column is one column of a table, as SQLite describes it.
type column struct {
	name, kind string
	required   bool
}

func columnsOf(t *testing.T, s *Store, table string) []column {
	t.Helper()
	rows, err := s.read.QueryContext(t.Context(), `SELECT name, type, "notnull" OR pk FROM pragma_table_info(?) ORDER BY cid`, table)
	list, err := collect(rows, err, func(row scanner) (column, error) {
		var c column
		err := row.Scan(&c.name, &c.kind, &c.required)
		return c, err
	})
	if err != nil || len(list) == 0 {
		t.Fatalf("the columns of %s: %v", table, err)
	}
	return list
}

// valueOf is a value for a column that no other column and no other row n
// has: a number, bytes or text, as the column's kind asks.
func valueOf(c column, at, n int) any {
	switch c.kind {
	case "INTEGER":
		return n*100 + at
	case "BLOB":
		return []byte{byte(n), byte(at), 3, 4}
	}
	return fmt.Sprintf("%s %d", c.name, n)
}

// fillRow writes row n of a table with a value in every column it has,
// whichever columns the migrations have given it by now. set names the
// values that cannot be any value.
func fillRow(t *testing.T, s *Store, table string, n int, set map[string]any) {
	t.Helper()
	var names, marks []string
	var values []any
	for at, c := range columnsOf(t, s, table) {
		value, ok := set[c.name]
		if !ok {
			value = valueOf(c, at, n)
		}
		names, marks, values = append(names, c.name), append(marks, "?"), append(values, value)
	}
	query := "INSERT INTO " + table + " (" + strings.Join(names, ", ") + ") VALUES (" + strings.Join(marks, ", ") + ")"
	if _, err := s.write.ExecContext(t.Context(), query, values...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// wholeRows is every row of a table with every column it has, as text.
func wholeRows(t *testing.T, s *Store, table string) string {
	t.Helper()
	list := columnsOf(t, s, table)
	rows, err := s.read.QueryContext(t.Context(), "SELECT * FROM "+table+" ORDER BY 1")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var b strings.Builder
	for rows.Next() {
		values := make([]any, len(list))
		into := make([]any, len(list))
		for i := range values {
			into[i] = &values[i]
		}
		if err := rows.Scan(into...); err != nil {
			t.Fatal(err)
		}
		for i, c := range list {
			fmt.Fprintf(&b, "%s=%v ", c.name, values[i])
		}
		b.WriteString("\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A restore carries the tablets into the database that takes over, and a
// reset the sites and the settings. The statements that do it name their
// columns by hand, so a column that a later migration gives one of these
// tables is not carried until someone adds it to them, and nothing says so:
// the key of a tablet's browser was such a column. Here every column there
// is gets a value, and each has to arrive.
func TestWhatIsCarriedOverArrivesWhole(t *testing.T) {
	ctx := t.Context()

	// A tablet that both databases know is afterwards, in the restored one,
	// as it is in the one that is replaced.
	old, restored := open(t), open(t)
	fillRow(t, old, "kiosk", 1, nil)
	fillRow(t, restored, "kiosk", 1, nil)
	// What makes it the same tablet stays, and everything else is another
	// value or none.
	same := []string{"id", "site", "created_at"}
	var others []string
	for at, c := range columnsOf(t, restored, "kiosk") {
		switch {
		case slices.Contains(same, c.name):
		case c.required:
			if _, err := restored.write.ExecContext(ctx, "UPDATE kiosk SET "+c.name+" = ?", valueOf(c, at, 2)); err != nil {
				t.Fatal(err)
			}
			others = append(others, c.name)
		default:
			if _, err := restored.write.ExecContext(ctx, "UPDATE kiosk SET "+c.name+" = NULL"); err != nil {
				t.Fatal(err)
			}
			others = append(others, c.name)
		}
	}
	if len(others) < 7 || wholeRows(t, old, "kiosk") == wholeRows(t, restored, "kiosk") {
		t.Fatalf("the two tablets do not differ before the restore, in %v", others)
	}
	tablets, err := old.tablets(ctx)
	if err == nil {
		err = restored.keepTablets(ctx, tablets)
	}
	if err != nil {
		t.Fatal(err)
	}
	if was, is := wholeRows(t, old, "kiosk"), wholeRows(t, restored, "kiosk"); was != is {
		t.Errorf("a restore does not carry a tablet whole. A column is missing in tablets or keepTablets:\nwas %sis  %s", was, is)
	}

	// A site and a setting are in the reset database as they were. A site's
	// place is its place among the sites, and the first has the first.
	before, reset := open(t), open(t)
	fillRow(t, before, "site", 1, map[string]any{"position": 1})
	fillRow(t, before, "setting", 1, nil)
	if err := before.carrySettings(ctx, reset); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"site", "setting"} {
		if was, is := wholeRows(t, before, table), wholeRows(t, reset, table); was != is || was == "" {
			t.Errorf("a reset does not carry the table %s whole. A column is missing where the store reads or writes it:\nwas %sis  %s", table, was, is)
		}
	}
}
