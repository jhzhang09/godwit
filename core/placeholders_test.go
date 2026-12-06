package core

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// SQL IN-list marks live in placeholders (labels.go). A second helper or an
// inline strings.TrimSuffix(strings.Repeat("?,", ...)) copies the same shape
// and drifts; call placeholders instead.
func TestSQLPlaceholdersThroughHelper(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		if filepath.Dir(p) != "." {
			return nil // package core's own files only; subpackages keep their own helpers for now
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if !ok || fn.Name == nil {
				return true
			}
			if fn.Name.Name == "placeholders" {
				return false // the one allowed definition
			}
			ast.Inspect(fn, func(m ast.Node) bool {
				call, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				if isTrimSuffixRepeatQMark(call) {
					t.Errorf("%s: use placeholders instead of strings.TrimSuffix(strings.Repeat(\"?,\", ...))", fset.Position(call.Pos()))
				}
				return true
			})
			return false
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// isTrimSuffixRepeatQMark reports call == strings.TrimSuffix(strings.Repeat("?,", ...), ...).
func isTrimSuffixRepeatQMark(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "TrimSuffix" {
		return false
	}
	if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "strings" {
		return false
	}
	if len(call.Args) < 1 {
		return false
	}
	inner, ok := call.Args[0].(*ast.CallExpr)
	if !ok {
		return false
	}
	isel, ok := inner.Fun.(*ast.SelectorExpr)
	if !ok || isel.Sel.Name != "Repeat" {
		return false
	}
	if id, ok := isel.X.(*ast.Ident); !ok || id.Name != "strings" {
		return false
	}
	if len(inner.Args) < 1 {
		return false
	}
	lit, ok := inner.Args[0].(*ast.BasicLit)
	if !ok {
		return false
	}
	return lit.Value == `"?,"`
}
