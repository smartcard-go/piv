package piv_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// An interface is declared, with a name and a comment that says what it asks
// for, never invented inline: not in a type assertion, a parameter, a field
// or a type parameter's constraint. any is fine. golangci-lint has no linter
// for this, so this test is the rule, for every Go file of the module.
func TestNoInterfaceIsInventedInline(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && path != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "tools"):
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go"):
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		for _, at := range inlineInterfaces(file) {
			t.Errorf("%v: an interface invented inline; declare it as a type of its own", fset.Position(at))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// inlineInterfaces are where file writes an interface with methods or
// embedded types other than as the type of a type declaration.
func inlineInterfaces(file *ast.File) []token.Pos {
	declared := map[*ast.InterfaceType]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if spec, ok := n.(*ast.TypeSpec); ok {
			if it, ok := spec.Type.(*ast.InterfaceType); ok {
				declared[it] = true
			}
		}
		return true
	})
	var out []token.Pos
	ast.Inspect(file, func(n ast.Node) bool {
		if it, ok := n.(*ast.InterfaceType); ok && !declared[it] && len(it.Methods.List) > 0 {
			out = append(out, it.Pos())
		}
		return true
	})
	return out
}
