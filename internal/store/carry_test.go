package store

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// column describes one column of a table, as SQLite reports it.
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
		t.Fatalf("reading the columns of table %s: error %v, want at least one column", table, err)
	}
	return list
}

// valueOf returns a value for column c of row n that no other column and no
// other row uses: a number, bytes or text, depending on the column's type.
func valueOf(c column, at, n int) any {
	switch c.kind {
	case "INTEGER":
		return n*100 + at
	case "BLOB":
		return []byte{byte(n), byte(at), 3, 4}
	}
	return fmt.Sprintf("%s %d", c.name, n)
}

// fillRow inserts row n into a table with a value in every column, including
// any column that a later migration added. set supplies the columns that need
// a specific value.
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

// wholeRows returns every row of a table, with all of its columns, as text.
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

// A restore copies the tablets into the new database, and a reset copies the
// sites and the settings. The statements that copy them list their columns
// explicitly. A column that a later migration adds to one of these tables is
// therefore not copied until someone adds it to those statements, and
// nothing reports the omission. The key of a tablet's browser was such a
// column. This test gives every column a value and checks that each one
// arrives.
func TestRestoreAndResetCopyEveryColumn(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	// After a restore, a tablet that exists in both databases is identical in
	// the restored database to the one in the database it replaces.
	old, restored := open(t), open(t)
	fillRow(t, old, "kiosk", 1, nil)
	fillRow(t, restored, "kiosk", 1, nil)
	// The columns that identify the tablet stay the same. Every other column
	// gets a different value or NULL.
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
	if len(others) < 7 {
		t.Fatalf("test setup: before the restore the kiosk rows of the two databases must differ in at least 7 columns; the %d columns changed are %v", len(others), others)
	}
	if was, is := wholeRows(t, old, "kiosk"), wholeRows(t, restored, "kiosk"); was == is {
		t.Fatalf("test setup: before the restore the kiosk rows of the two databases must differ, and they are the same:\n%s", was)
	}
	tablets, err := old.tablets(ctx)
	if err == nil {
		err = restored.keepTablets(ctx, tablets)
	}
	if err != nil {
		t.Fatal(err)
	}
	if was, is := wholeRows(t, old, "kiosk"), wholeRows(t, restored, "kiosk"); was != is {
		t.Errorf("the restore did not copy every column of the kiosk row. A column is missing in tablets or keepTablets:\nwas %sis  %s", was, is)
	}

	// After a reset, a site and a setting are unchanged in the new database.
	// A site's position is its order among the sites, so the first site has
	// position 1.
	before, reset := open(t), open(t)
	fillRow(t, before, "site", 1, map[string]any{"position": 1})
	fillRow(t, before, "setting", 1, nil)
	if err := before.carrySettings(ctx, reset); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"site", "setting"} {
		if was, is := wholeRows(t, before, table), wholeRows(t, reset, table); was != is || was == "" {
			t.Errorf("the reset did not copy every column of the table %s. A column is missing where the store reads or writes that table:\nwas %sis  %s", table, was, is)
		}
	}
}
