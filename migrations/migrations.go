// Package migrations holds the schema as numbered SQL files, embedded and
// applied in order at startup. Migrations only add (a table, an index, or a
// nullable or defaulted column); nothing is renamed, dropped or retyped, so
// an older binary runs against any newer schema and rollback is safe.
package migrations

import "embed"

// Files holds every NNN_name.sql file in this directory.
//
//go:embed *.sql
var Files embed.FS
