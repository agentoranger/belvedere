package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/agentoranger/belvedere/"

// imports lists the import paths of the Go files in one folder, excluding
// test files.
func imports(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var list []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range parsed.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			list = append(list, path)
		}
	}
	return list
}

// The guide's dependency direction. A package imports exactly the packages
// of this module that are listed for it, so the table is the program's
// shape: an import that is not listed fails, and so does a listed one that
// no file imports any more. Its tests may also import the packages that
// cmd/visitor wires its code to.
func TestImportDirection(t *testing.T) {
	t.Parallel()
	allowed := map[string][]string{
		"visit":       {},
		"brand":       {},
		"atomicfile":  {},
		"web":         {},
		"backup":      {"internal/atomicfile", "internal/web"},
		"auth":        {"internal/atomicfile", "internal/certs", "internal/m365", "internal/web"},
		"m365":        {"internal/atomicfile", "internal/certs", "internal/pace", "internal/web"},
		"email":       {"internal/atomicfile", "internal/brand", "internal/certs", "internal/m365", "internal/pace", "internal/visit", "internal/web"},
		"certs":       {"internal/brand", "internal/web"},
		"system":      {"internal/atomicfile", "internal/certs", "internal/web"},
		"apply":       {"internal/acme", "internal/brand", "internal/certs", "internal/system"},
		"acme":        {"internal/atomicfile", "internal/dnsq", "internal/system"},
		"store":       {"internal/atomicfile", "internal/brand", "internal/visit", "migrations"},
		"notify":      {"internal/brand", "internal/email", "internal/m365", "internal/pace", "internal/settings", "internal/store", "internal/web"},
		"audit":       {"internal/atomicfile", "internal/certs", "internal/m365", "internal/pace", "internal/store", "internal/web"},
		"pace":        {},
		"sched":       {},
		"dnsq":        {},
		"oidctest":    {},
		"ldaptest":    {},
		"smtptest":    {"internal/ldaptest"},
		"syslogtest":  {"internal/ldaptest"},
		"browsertest": {},
		"m365test":    {"internal/m365", "internal/oidctest"},
		"storetest":   {},
		"media":       {"internal/web"},
		"settings":    {"internal/brand", "internal/visit", "internal/store", "internal/web", "internal/media"},
		"kiosk":       {"internal/brand", "internal/visit", "internal/store", "internal/web", "internal/settings", "internal/media"},
		"admin":       {"internal/brand", "internal/visit", "internal/store", "internal/web", "internal/backup", "internal/auth", "internal/settings", "internal/certs", "internal/system", "internal/media", "internal/m365", "internal/email", "internal/audit"},
	}
	dirs, err := os.ReadDir("../../internal")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		list, known := allowed[dir.Name()]
		if !known {
			t.Errorf("internal/%s is not in the guide's list of packages (the allowed map of this test)", dir.Name())
			continue
		}
		delete(allowed, dir.Name())
		var used []string
		for _, path := range imports(t, filepath.Join("../../internal", dir.Name())) {
			if rest, own := strings.CutPrefix(path, module); own {
				used = append(used, rest)
			}
		}
		slices.Sort(used)
		slices.Sort(list)
		if used = slices.Compact(used); !slices.Equal(used, list) {
			t.Errorf("internal/%s imports %v of this module, and its list of allowed imports is %v", dir.Name(), used, list)
		}
	}
	for name := range allowed {
		t.Errorf("the allowed map of this test lists internal/%s, which is no package", name)
	}
}

// internal/store is the only package that imports the SQLite driver.
// internal/backup, internal/apply and internal/acme are the only packages
// that start another program: backup runs as the service, apply as root's
// own run, and acme as the ACME user's. internal/browsertest starts the
// browser and is in neither build.
func TestRestrictedImports(t *testing.T) {
	t.Parallel()
	only := map[string][]string{
		"modernc.org/sqlite":                 {"store"},
		"os/exec":                            {"backup", "apply", "acme", "browsertest"},
		"github.com/go-ldap/ldap/v3":         {"auth"},
		"github.com/coreos/go-oidc/v3/oidc":  {"auth"},
		"golang.org/x/oauth2":                {"auth"},
		"software.sslmate.com/src/go-pkcs12": {"certs"},
	}
	dirs, err := os.ReadDir("../../internal")
	if err != nil {
		t.Fatal(err)
	}
	folders := []string{"."}
	for _, dir := range dirs {
		folders = append(folders, filepath.Join("../../internal", dir.Name()))
	}
	for _, folder := range folders {
		for _, path := range imports(t, folder) {
			if owners, limited := only[path]; limited && !slices.Contains(owners, filepath.Base(folder)) {
				t.Errorf("%s imports %s, which only internal/%s may import", folder, path, strings.Join(owners, " and internal/"))
			}
		}
	}
}

// The dependency budget: the standard library plus exactly these direct
// modules. Tools and what they bring with them are marked indirect.
func TestDependencyBudget(t *testing.T) {
	t.Parallel()
	budget := []string{
		"modernc.org/sqlite",
		"github.com/coreos/go-oidc/v3",
		"golang.org/x/oauth2",
		"rsc.io/qr",
		"github.com/go-ldap/ldap/v3",
		"software.sslmate.com/src/go-pkcs12",
	}
	body, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "require "))
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.HasPrefix(fields[1], "v") || strings.Contains(line, "// indirect") {
			continue
		}
		if !slices.Contains(budget, fields[0]) {
			t.Errorf("go.mod requires %s directly, which is outside the dependency budget", fields[0])
		}
	}
}

// Tests run in parallel, which is what keeps the check short: most of a
// test's time is processor time, and the builder has several cores. Every
// test starts with t.Parallel(), so it must not change anything that
// another test of its package reads. A test that has to (it measures time,
// sets an environment variable, or replaces a package variable) says why in
// its comment, in a line that starts with "Not parallel:".
func TestEveryTestIsParallelOrExplainsWhyNot(t *testing.T) {
	t.Parallel()
	for _, root := range []string{"../../cmd", "../../internal", "../../web"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			for _, decl := range file.Decls {
				test, ok := decl.(*ast.FuncDecl)
				if !ok || test.Recv != nil || !strings.HasPrefix(test.Name.Name, "Test") || test.Name.Name == "TestMain" {
					continue
				}
				if strings.Contains(test.Doc.Text(), "Not parallel:") {
					continue
				}
				if !startsParallel(test) {
					t.Errorf("%s: %s does not start with t.Parallel(), and its comment has no line \"Not parallel:\" with the reason", filepath.ToSlash(path), test.Name.Name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// startsParallel reports whether the first statement of a test is a call of
// Parallel on the test's own parameter.
func startsParallel(test *ast.FuncDecl) bool {
	if len(test.Body.List) == 0 || len(test.Type.Params.List) != 1 || len(test.Type.Params.List[0].Names) != 1 {
		return false
	}
	statement, ok := test.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := statement.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	method, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || method.Sel.Name != "Parallel" {
		return false
	}
	receiver, ok := method.X.(*ast.Ident)
	return ok && receiver.Name == test.Type.Params.List[0].Names[0].Name
}
