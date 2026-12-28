package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"github.com/agentoranger/belvedere/internal/storetest"
)

// released is the content of a made-up database that every release has opened
// in turn, in the form that each one's own statements wrote. A line holds what
// the first release with that schema version, or with a new form of an event,
// added; a release that has no line changed neither. The hashes are those of
// the bytes that docs/design/record.md defines, computed outside this program as
// those of TestGoldenHashes are. A line never changes. The release that brings
// a migration adds a line, with a row for each new table and a value for each
// new column.
var released = []struct {
	version string
	schema  int
	rows    string
}{
	{"v0.10.1", 6, `
		INSERT INTO site (code, name, zone, position) VALUES
			('NYC', 'New York', 'America/New_York', 1),
			('STL', 'St. Louis', 'America/Chicago', 2);
		INSERT INTO setting (key, value) VALUES
			('organization', 'Example Aerospace'),
			('retention_days', '365');
		INSERT INTO kiosk (id, site, label, code_hash, code_expires_at, token_hash, created_at, enrolled_at, revoked_at) VALUES
			(1, 'NYC', 'Lobby', NULL, NULL, '8b8ee42020353a71ba53075835f8af6dcc5c8a97dc20ae24c060dac8d753cd54', '2025-12-08T14:10:00Z', '2025-12-08T14:11:00Z', NULL),
			(2, 'STL', 'Dock', NULL, NULL, NULL, '2025-12-08T14:20:00Z', '2025-12-08T14:21:00Z', '2026-06-01T12:00:00Z'),
			(3, 'STL', 'Gate', 'a00d76646eba91b057841554d5c8334f498dc592ed744bce404f21fe271cd36e', '2026-12-10T13:50:00Z', NULL, '2026-12-10T13:40:00Z', NULL, NULL);
		INSERT INTO user (id, source, subject, name, role, password, must_change, totp_key, totp_step, created_at, seen_at) VALUES
			(1, 'local', 'admin', 'Administrator', 'administrator', 'pbkdf2-sha256$600000$AAECAwQFBgcICQoLDA0ODw$uwbIwLHdW/1OQPTil6LQ5k2n75S0uOwgmJAhyLQVNq0', 0,
				x'3132333435363738393031323334353637383930', 59896980, '2025-12-08T14:00:00Z', '2026-12-10T13:30:00Z'),
			(2, 'oidc', 'oid-kim', 'Kim Host', 'host', NULL, 0, NULL, 0, '2025-12-08T14:30:00Z', NULL),
			(3, 'ldap', 'guid-hal', 'Hal Host', 'host', NULL, 0, NULL, 0, '2025-12-08T14:30:00Z', '2026-12-09T15:00:00Z');
		INSERT INTO user_site (user_id, site) VALUES (2, 'NYC'), (3, 'NYC');
		INSERT INTO admin_session (id_hash, user, user_id, created_at, last_seen_at) VALUES
			('1c1dc0c8101117c555c4bc7ba8e72f4cc46ec5e8e6e7cc82e99afa76b11dbed1', 'Administrator', 1, '2026-12-10T13:30:00Z', '2026-12-10T13:45:00Z');
		INSERT INTO directory_person (site, name) VALUES ('NYC', 'Hal Host'), ('NYC', 'Kim Host');
		INSERT INTO expected_guest (id, site, day, name, company, host, purpose, entered_by, entered_at) VALUES
			('GUESTEXPECTEDATNEWYORKA234', 'NYC', '2026-12-11', 'Katherine Johnson', 'Acme', 'Kim Host', 'Meeting', 'Administrator', '2026-12-10T13:35:00Z');
		INSERT INTO nda_version (id, body, body_sha256, published_at, published_by) VALUES
			(1, 'Keep it confidential.', 'efd8757b0a3945e80081c87d0f8fae15a98d725fb85e2998770da41229719425', '2025-12-08T14:05:00Z', 'Administrator'),
			(2, 'Keep it very confidential.', '16442158152962bed5b360e3e4bb2a159db361d86844bc38e0720f9585de8da2', '2026-12-10T13:30:00Z', 'Administrator');
		INSERT INTO visitor_detail (visit_id, salt, name, company, email, host, purpose, us_person) VALUES
			('3f2b8c1e-5d4a-4f6b-9a7c-000000000002', '202122232425262728292a2b2c2d2e2f', 'Ada Lovelace', 'Acme', 'ada@example.com', 'Kim Host', 'Meeting', 1),
			('3f2b8c1e-5d4a-4f6b-9a7c-000000000003', '303132333435363738393a3b3c3d3e3f', 'Zoë Müller', '', NULL, 'Hal Host', 'Site tour', 0),
			('3f2b8c1e-5d4a-4f6b-9a7c-000000000004', '404142434445464748494a4b4c4d4e4f', 'Grace Hopper', 'Acme', NULL, 'Kim Host', 'Meeting', 1);
		INSERT INTO event (seq, visit_id, type, site, kiosk_id, at, nda_version_id, detail_digest, replaced_head, prev_hash, row_hash) VALUES
			(1, NULL, 'reset', NULL, NULL, '2025-12-08T14:00:00Z', NULL, NULL, 'abababababababababababababababababababababababababababababababab',
				'0000000000000000000000000000000000000000000000000000000000000000', '8c58aa92f26091c1a69a35299e3ac21c2661422dfc5545b62a09b2bdc08d678c'),
			(2, '3f2b8c1e-5d4a-4f6b-9a7c-000000000001', 'check_in', 'NYC', 1, '2025-12-08T15:00:00Z', 1, '1628a0ccced597bd6d195695249e1882e4d48acb93f5404aa9bb7e9d93d25c44', NULL,
				'8c58aa92f26091c1a69a35299e3ac21c2661422dfc5545b62a09b2bdc08d678c', 'c1c97e527e095e2ac63d3c105c26522c285c7351d5f1444d448ee50699874778'),
			(3, '3f2b8c1e-5d4a-4f6b-9a7c-000000000001', 'auto_close', 'NYC', NULL, '2025-12-09T05:00:00Z', NULL, NULL, NULL,
				'c1c97e527e095e2ac63d3c105c26522c285c7351d5f1444d448ee50699874778', '81688aec57412385604d1b4a281d9b6674082b99486d127a4914e3fbe7a7d39c'),
			(4, '3f2b8c1e-5d4a-4f6b-9a7c-000000000001', 'purge', 'NYC', NULL, '2026-12-08T15:01:00Z', NULL, NULL, NULL,
				'81688aec57412385604d1b4a281d9b6674082b99486d127a4914e3fbe7a7d39c', '6642defb6b1d3f283a6327f3f06affb792f9b447efc9cdbf6c8e7197666a99a1'),
			(5, '3f2b8c1e-5d4a-4f6b-9a7c-000000000002', 'check_in', 'NYC', 1, '2026-12-09T15:00:00Z', 1, '774ccd275a2c230220fe5025f382ed9337c3c2c4c6158ac1b07e34f29ec6242a', NULL,
				'6642defb6b1d3f283a6327f3f06affb792f9b447efc9cdbf6c8e7197666a99a1', 'dd8975bf707e436dddffa139800f57b92ed484970664f0d0ec37033a77f67ddf'),
			(6, '3f2b8c1e-5d4a-4f6b-9a7c-000000000003', 'check_in', 'NYC', 1, '2026-12-09T15:10:00Z', 1, '444632dd45454c5264db0c2af2eafc5f43a26e87b73a6679ec32ef28be06f767', NULL,
				'dd8975bf707e436dddffa139800f57b92ed484970664f0d0ec37033a77f67ddf', '5eda1d3c546b386bb1fc803cc3b98484ae002e844dc459d96a349b3f778ac0ac'),
			(7, '3f2b8c1e-5d4a-4f6b-9a7c-000000000002', 'check_out', 'NYC', 1, '2026-12-09T16:00:00Z', NULL, NULL, NULL,
				'5eda1d3c546b386bb1fc803cc3b98484ae002e844dc459d96a349b3f778ac0ac', '35e937de874568296c77334663a2b92b8fc8441365d1961b74aa27ac7e5ab337'),
			(8, '3f2b8c1e-5d4a-4f6b-9a7c-000000000003', 'check_out', 'NYC', 1, '2026-12-09T16:10:00Z', NULL, NULL, NULL,
				'35e937de874568296c77334663a2b92b8fc8441365d1961b74aa27ac7e5ab337', '595eb6620c37cf936929d9c5d1d7277110dba8d47410dff760a16d04b5272602'),
			(9, '3f2b8c1e-5d4a-4f6b-9a7c-000000000003', 'check_out_undone', 'NYC', 1, '2026-12-09T16:10:10Z', NULL, NULL, NULL,
				'595eb6620c37cf936929d9c5d1d7277110dba8d47410dff760a16d04b5272602', '835be1ca82a9a3fc991590921732c7feedf62b90def746b4a69b8888607b4424'),
			(10, '3f2b8c1e-5d4a-4f6b-9a7c-000000000003', 'staff_check_out', 'NYC', NULL, '2026-12-09T17:00:00Z', NULL, NULL, NULL,
				'835be1ca82a9a3fc991590921732c7feedf62b90def746b4a69b8888607b4424', '4817229e83970ee44410072a47274727902a741a3a4c0c3eb4b0d34748f81c83'),
			(11, NULL, 'restore', NULL, NULL, '2026-12-10T13:00:00Z', NULL, NULL, 'cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd',
				'4817229e83970ee44410072a47274727902a741a3a4c0c3eb4b0d34748f81c83', 'e9f88282f9bcc9bffe8e2fd3789f3cfd525fa95385b551de8a9962da33d6701c'),
			(12, '3f2b8c1e-5d4a-4f6b-9a7c-000000000004', 'check_in', 'NYC', 1, '2026-12-10T14:00:00Z', 2, '829a1a7be4133d52551689e2d2fddcb8ff6858c4a5587ddd2f94eb18eac9c1e8', NULL,
				'e9f88282f9bcc9bffe8e2fd3789f3cfd525fa95385b551de8a9962da33d6701c', '5c4170280c663a5803d6f62620ddf082601270c11edb600a9fa9b36b4a469255');`},
	// The first publish events, which its first start appended for the texts.
	{"v0.12.0", 6, `
		INSERT INTO event (seq, visit_id, type, site, kiosk_id, at, nda_version_id, detail_digest, replaced_head, prev_hash, row_hash) VALUES
			(13, NULL, 'publish', NULL, NULL, '2026-12-10T14:10:00Z', 1, 'efd8757b0a3945e80081c87d0f8fae15a98d725fb85e2998770da41229719425', NULL,
				'5c4170280c663a5803d6f62620ddf082601270c11edb600a9fa9b36b4a469255', '7e36fe745f7758b4bdbd8117f597b6d927a272c84478cd6a082357edfce6d5c8'),
			(14, NULL, 'publish', NULL, NULL, '2026-12-10T14:10:00Z', 2, '16442158152962bed5b360e3e4bb2a159db361d86844bc38e0720f9585de8da2', NULL,
				'7e36fe745f7758b4bdbd8117f597b6d927a272c84478cd6a082357edfce6d5c8', '889a2aa39cfb26dace6e3725725a6b95fffeafc2067e845e7dc83c83e176033e');`},
	{"v0.13.0", 8, `
		INSERT INTO expected_guest (id, site, day, name, company, host, purpose, entered_by, entered_at, us_person, email) VALUES
			('GUESTEXPECTEDATNEWYORKB234', 'NYC', '2026-12-11', 'Raj Patel', 'Acme', 'Hal Host', 'Meeting', 'Administrator', '2026-12-10T14:15:00Z', 1, 'raj@example.com');`},
	// The first restore over a database that could not be read: it names no
	// head. A restore ends every session.
	{"v0.14.0", 8, `
		DELETE FROM admin_session;
		INSERT INTO event (seq, visit_id, type, site, kiosk_id, at, nda_version_id, detail_digest, replaced_head, prev_hash, row_hash) VALUES
			(15, NULL, 'restore', NULL, NULL, '2026-12-10T14:20:00Z', NULL, NULL, NULL,
				'889a2aa39cfb26dace6e3725725a6b95fffeafc2067e845e7dc83c83e176033e', '313a0e16b9d681cc3a5bf84cc1648ebf1bc70a20f5a072a38c5c41486952e8dd');`},
	{"v0.15.0", 10, `
		UPDATE kiosk SET device_key = x'606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f' WHERE id = 1;`},
	{"v0.16.0", 11, `
		UPDATE user SET sign_in = 'kim@example.com' WHERE id = 2;
		UPDATE user SET sign_in = 'hal' WHERE id = 3;`},
	{"v0.17.0", 15, `
		UPDATE user_identity SET upn = 'kim@example.com' WHERE source = 'oidc' AND subject = 'oid-kim';
		UPDATE user_identity SET upn = 'hal@example.com', sid = 'S-1-5-21-1004336348-1177238915-682003330-1104' WHERE source = 'ldap' AND subject = 'guid-hal';
		UPDATE user SET mail = 'kim@example.com' WHERE id = 2;
		UPDATE site SET desk_mail = 'desk@example.com' WHERE code = 'NYC';
		DELETE FROM site_person;
		INSERT INTO site_person (site, person, name, mail, upn, entra) VALUES
			('NYC', 'hal@example.com', 'Hal Host', '', 'hal@example.com', ''),
			('NYC', 'kim@example.com', 'Kim Host', 'kim@example.com', 'kim@example.com', 'oid-kim');
		INSERT INTO visitor_detail (visit_id, salt, name, company, email, host, purpose, us_person) VALUES
			('3f2b8c1e-5d4a-4f6b-9a7c-000000000005', '505152535455565758595a5b5c5d5e5f', 'Raj Patel', 'Acme', 'raj@example.com', 'Kim Host', 'Meeting', 1);
		INSERT INTO event (seq, visit_id, type, site, kiosk_id, at, nda_version_id, detail_digest, replaced_head, prev_hash, row_hash) VALUES
			(16, '3f2b8c1e-5d4a-4f6b-9a7c-000000000005', 'check_in', 'NYC', 1, '2026-12-10T14:30:00Z', 2, '39452752ee843d32dcfcb32128a1915b225937fe6eee6906720d1f7869acd797', NULL,
				'313a0e16b9d681cc3a5bf84cc1648ebf1bc70a20f5a072a38c5c41486952e8dd', '384680e8b8230ed3385b0c3d839e86608dd3c8f2a59dabcf27b07661508c3722');
		INSERT INTO visit_person (visit_id, name, mail, upn, entra, entered_by, at) VALUES
			('3f2b8c1e-5d4a-4f6b-9a7c-000000000005', 'Kim Host', 'kim@example.com', 'kim@example.com', 'oid-kim', 'Administrator', '2026-12-10T14:30:00Z');
		INSERT INTO expected_guest (id, site, day, name, company, host, purpose, entered_by, entered_at, us_person, email,
			host_mail, host_upn, host_entra, host_told, host_told_teams) VALUES
			('GUESTEXPECTEDATNEWYORKC234', 'NYC', '2026-12-11', 'Jane Doe', '', 'Kim Host', 'Meeting', 'Hal Host', '2026-12-10T14:35:00Z', NULL, NULL,
				'kim@example.com', 'kim@example.com', 'oid-kim', '2026-12-10T14:36:00Z', '2026-12-10T14:36:00Z');`},
	{"v0.19.0", 16, ""},
	{"v0.20.0", 19, `
		UPDATE user_identity SET mail = 'kim@example.com', unlinked = 1 WHERE source = 'oidc' AND subject = 'oid-kim';
		INSERT INTO admin_session (id_hash, user, user_id, source, role, created_at, last_seen_at) VALUES
			('4b533adb2e7cf51a91448cdd6d4b3125b3d196ba9511964d7bc9609b26c73b09', 'Kim Host', 2, 'oidc', 'host', '2026-12-10T14:40:00Z', '2026-12-10T14:40:00Z');`},
	{"v0.22.0", 20, ""},
	{"v0.24.0", 21, ""},
}

// contents reads the rows of each table, each row as the text that the
// table's expression in columns makes of it.
func contents(t *testing.T, db *sql.DB, columns map[string]string) map[string][]string {
	t.Helper()
	found := map[string][]string{}
	for table, values := range columns {
		rows, err := db.QueryContext(t.Context(), "SELECT "+values+" FROM "+table)
		if found[table], err = collect(rows, err, scanText); err != nil {
			t.Fatalf("reading the columns that %s had: %v", table, err)
		}
	}
	return found
}

// A kiosk may be updated from any release, and a backup from any release may
// be restored. Either way every row keeps its values, every event verifies as
// it was written, and the accounts, the tablet, the open visit and the guest
// who was expected still work. Every table, column, index and trigger stays
// too, since a rollback runs the older release on them.
func TestDatabaseOfEveryReleaseIsUpdatedAndRestored(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	list, err := loadMigrations()
	if err != nil {
		t.Fatal(err)
	}
	if last := released[len(released)-1]; last.schema != len(list) {
		t.Fatalf("the last line of released is %s with schema version %d, want version %d: add a line for the release that brings it", last.version, last.schema, len(list))
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// One connection: each further one would open its own empty database.
	db.SetMaxOpenConns(1)
	const everyColumn = "sqlite_schema m JOIN pragma_table_info(m.name) c"
	have := 0
	for _, from := range released {
		for ; have < from.schema; have++ {
			if err := list[have].apply(ctx, db); err != nil {
				t.Fatal(err)
			}
		}
		// Every release marks its file with this number, the letters VK01.
		if _, err := db.ExecContext(ctx, from.rows+"PRAGMA application_id = 1447768113"); err != nil {
			t.Fatalf("writing the rows of %s: %v", from.version, err)
		}
		path := filepath.Join(t.TempDir(), "visitor.db")
		if _, err := db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
			t.Fatal(err)
		}
		head, err := headIn(ctx, db)
		if err != nil {
			t.Fatal(err)
		}
		columns, err := pairs[string](db.QueryContext(ctx, `SELECT m.name, group_concat('quote(' || c.name || ')', ' || '' '' || ')
			FROM `+everyColumn+` WHERE m.type = 'table' GROUP BY m.name`))
		if err != nil {
			t.Fatal(err)
		}
		columns[everyColumn] = `m.name || '.' || c.name || ' ' || c.type || ' ' || c."notnull"`
		columns["sqlite_schema"] = "type || ' ' || name"
		before := contents(t, db, columns)
		for table, rows := range before {
			if from.schema == len(list) && len(rows) == 0 {
				t.Errorf("no line of released has a row for the table %s: add one to the line of the release that brought it", table)
			}
		}

		t.Run(from.version, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			here := open(t)
			if err := stage(t, here, path); err != nil {
				t.Fatalf("StageRestore of a backup from %s: %v", from.version, err)
			}
			here.Close()
			if replaced, err := ApplyPending(ctx, here.path, t0); err != nil || replaced == nil {
				t.Fatalf("ApplyPending of a backup from %s: replacement %+v, error %v, want a replacement and no error", from.version, replaced, err)
			}
			for _, way := range []struct {
				name, path string
				events     int64
				ended      string // the table a restore empties
			}{
				{"restored", here.path, head.Seq + 1, "admin_session"},
				{"updated", path, head.Seq, ""},
			} {
				s := reopen(t, way.path)
				after := contents(t, s.read, columns)
				for table, rows := range before {
					for _, row := range rows {
						if table != way.ended && !slices.Contains(after[table], row) {
							t.Errorf("%s from %s: %s lost the row\n%s\nand has\n%q", way.name, from.version, table, row, after[table])
						}
					}
				}
				// The store's own statements read these rows too, in which a
				// column added since holds its default or NULL.
				for table, read := range map[string]func() (int, error){
					"site":           func() (int, error) { list, err := s.Sites(ctx); return len(list), err },
					"user":           func() (int, error) { list, err := s.Users(ctx, "", 0); return len(list), err },
					"kiosk":          func() (int, error) { list, err := s.Kiosks(ctx); return len(list), err },
					"expected_guest": func() (int, error) { list, err := s.ExpectedGuests(ctx, nil); return len(list), err },
				} {
					if n, err := read(); err != nil || n != len(before[table]) {
						t.Errorf("%s from %s: the store reads %d rows of the table %s, error %v, want %d", way.name, from.version, n, table, err, len(before[table]))
					}
				}
				for i, want := range []struct {
					state       State
					guest, text string
				}{
					{StateClosedBySystem, "", "Keep it confidential."},
					{StateCheckedOut, "Ada Lovelace", "Keep it confidential."},
					{StateClosedByStaff, "Zoë Müller", "Keep it confidential."},
					{StateOpen, "Grace Hopper", "Keep it very confidential."},
				} {
					got, err := s.Record(ctx, storetest.VisitID(i+1))
					if err != nil || got.Visit.State != want.state || got.Visit.Detail.Name != want.guest || got.NDA.Body != want.text || got.Kiosk != "Lobby" {
						t.Errorf("%s from %s: visit %d is %+v, error %v, want %+v at the tablet Lobby", way.name, from.version, i+1, got, err, want)
					}
				}
				for source, subject := range map[string]string{SourceOIDC: "oid-kim", SourceLDAP: "guid-hal"} {
					if user, err := s.UserBySubject(ctx, source, subject); err != nil || !user.Is(source, subject) || user.Role != RoleHost || !user.Allows("NYC") {
						t.Errorf("%s from %s: the account %s of %s is %+v, error %v, want a Host of NYC with this identity", way.name, from.version, subject, source, user, err)
					}
				}
				lobby, err := s.KioskByToken(ctx, "token of the tablet in the lobby")
				if err == nil {
					_, arrived := s.CheckIn(ctx, lobby, detail(6, "Katherine Johnson"), "16442158152962bed5b360e3e4bb2a159db361d86844bc38e0720f9585de8da2", "GUESTEXPECTEDATNEWYORKA234", true, t0)
					err = errors.Join(arrived, s.CheckOut(ctx, lobby, storetest.VisitID(4), midnight, t0))
				}
				if err != nil {
					t.Errorf("%s from %s: check-in of a guest who was expected and check-out of the open visit at the tablet: %v", way.name, from.version, err)
				}
				if report, err := s.Verify(ctx, &head); err != nil || !report.OK() || report.Events != way.events+2 {
					t.Errorf("%s from %s: Verify against the head of %s: %+v, error %v, want no problems in %d events", way.name, from.version, from.version, report, err, way.events+2)
				}
			}
		})
	}
}
