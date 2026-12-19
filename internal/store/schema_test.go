package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"testing"
)

// made holds, for every schema version, the SHA-256 of the schema that the
// migrations up to it make: each table, index and trigger with the statement
// that SQLite stored for it, in the order of their names. SQLite stores a
// statement as it was written, with the comments and the spacing inside it,
// and a restore accepts a file only if its statements are exactly those that
// this binary's migrations make for the file's version (see check). A digest
// that changes therefore means that every backup made before the change
// would be refused. A migration gets its line when it is added, and no line
// ever changes.
var made = map[int]string{
	1:  "6beffd3a218df0917dc2433bc9891d937de2f7a535d8c759ef97f695797dd434",
	2:  "83b0c8fec6f000dd95b89fe62fab0385faab1641b12c805d6eaf8fc52f1321a7",
	3:  "97c5121d0ffae209b61a558448605f1efdc624ceabd6257ffa050eaded7386e9",
	4:  "0c3cdc2b051482bff2361cca94534dd2481fc619c2db8faa0e87149908cc754b",
	5:  "a441678646bd0c9798bc64704c077dc5f3667f66b6f184cc6cf28de825ba92ad",
	6:  "b0d518038b2e8937ecf123499d65b3edada50adf2c99e28e9d633b1bb4e57111",
	7:  "1f1a8b52046adac6e97d09e91a4211889751f508d6b28194c1178e41e3fd3a8f",
	8:  "173b911fe76133def72df3ea027155fd99252e7104437ebecf077134a290c2d9",
	9:  "18f67861a44f493d0489b2c9ddd8eaf93e22f8ef8a73aaca5c3a9519b1e51aaa",
	10: "c97e06e31fa5afa1d9fe100c905c31e736f77910939a8003e6672ba2c0002d76",
	11: "d22fdbb5f789346ed488389b41e6a8dfd0c3dbc5907af7e8920e68b0becef5df",
	12: "295da6fab581019bb9b51dc33b6205198205b2ea8101ba8c38f72de7bb2214df",
	13: "95062f255008836b7bc610852c6368551c80a2b498cd6541cb8e261337edc24e",
	14: "0bb6cccd1bb5c21148d644f76008824dc0d0c00d4d5d7ba1a43e643b4fce0266",
	15: "7d72dee0b7fe6c26c79e8fe1a4696c0a0594775e28722037d6a752c25d176428",
	16: "1245d2ffa80387f20bea40df7b4313758ea53c57e8ce36e0beb42613ad0f87eb",
	17: "4e4385d5e3d3f5e0a3692c351f6fbb23e799be7e4b4808b874a40f86bf0ecefd",
	18: "5503c276ca2c12fe790a1387eec0d488e08464283a4104156b394448223bad8b",
	19: "70514a4951ffd75dbdb6f3ee2d11e478d790f47e48b408bbf49380deea5fc33a",
	20: "9c5b58edd5486a6c44771a262e13d00b38a5abcbdd8034dac7dad9b477c76b4d",
	21: "513038e16a419100e84b37a3aa3ba85688629677cf3c1d430007eabed8d19023",
}

// A released migration never changes: not a column, and not a letter of a
// comment inside a statement. The same test fails if an update of SQLite
// stores the statement of an added column differently.
func TestMigrationsMakeTheSchemaTheyWereReleasedWith(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(made) > len(list) {
		t.Errorf("%d schema versions have a digest and %d migrations exist: a migration was removed", len(made), len(list))
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// One connection, because each further one would open an empty database
	// of its own.
	db.SetMaxOpenConns(1)
	for _, m := range list {
		if err := m.apply(ctx, db); err != nil {
			t.Fatal(err)
		}
		schema, err := readSchema(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.New()
		for _, name := range slices.Sorted(maps.Keys(schema)) {
			fmt.Fprintf(digest, "%s\x00%s\x00", name, schema[name])
		}
		got := hex.EncodeToString(digest.Sum(nil))
		switch want, known := made[m.version]; {
		case !known:
			t.Errorf("migration %s has no digest. Add this line to made:\n\t%d: %q,", m.name, m.version, got)
		case got != want:
			t.Errorf("the schema after migration %s has the digest %s, and its recorded digest is %s. A statement of this migration changed, or SQLite stores one differently, "+
				"and a restore would refuse every backup made before. Put the migration back as it was: a change to the schema is a new migration.", m.name, got, want)
			// Every later version includes this one, so it would only
			// repeat the report.
			return
		}
	}
}
