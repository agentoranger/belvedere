package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// store.OpenWith opens the database through a driver that the caller
// names, so that a test can make a statement fail. Only tests may call it:
// in the service, no setting and no request chooses the driver.
func TestOnlyTestsOpenTheStoreThroughAnotherDriver(t *testing.T) {
	t.Parallel()
	const declared = "../../internal/store/store.go"
	for _, root := range []string{"../../cmd", "../../internal", "../../web"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			uses := 0
			ast.Inspect(file, func(node ast.Node) bool {
				if name, ok := node.(*ast.Ident); ok && name.Name == "OpenWith" {
					uses++
				}
				return true
			})
			// The one use in the store's own file is the declaration.
			if path = filepath.ToSlash(path); path == declared {
				uses--
			}
			if uses != 0 {
				t.Errorf("%s names OpenWith outside its declaration: only a test opens the store through another driver", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
