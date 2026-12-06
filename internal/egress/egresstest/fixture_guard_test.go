package egresstest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Guard fixture construction rather than searching for endpoint strings:
// some fakes take their handler or expected path from another package.
func TestSignalFixtureGuard(t *testing.T) {
	const root = "../../.."
	data, err := os.ReadFile("testdata/non-signal-fixtures.txt")
	if err != nil {
		t.Fatal(err)
	}
	allow := map[string]int{}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			allow[line]++
		}
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "third_party" || entry.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || filepath.Dir(path) == filepath.Join(root, "internal/egress/egresstest") {
			return nil
		}
		file, _ := filepath.Rel(root, path)
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		for _, site := range rawFixtures(fset, f, strings.HasSuffix(path, "_test.go")) {
			key := filepath.ToSlash(file) + " " + site.site
			if allow[key] == 0 {
				t.Errorf("%s:%d: unchecked fixture; use the Signal recorder or explain the non-Signal fixture: %s", file, site.line, key)
			}
			allow[key]--
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key, n := range allow {
		if n > 0 {
			t.Errorf("remove stale fixture allowance: %s", key)
		}
	}
}

type rawFixture struct {
	line int
	site string
}

func rawFixtures(fset *token.FileSet, f *ast.File, testFile bool) []rawFixture {
	httpTest := ""
	for _, spec := range f.Imports {
		if spec.Path.Value == strconv.Quote("net/http/httptest") {
			httpTest = "httptest"
			if spec.Name != nil {
				httpTest = spec.Name.Name
			}
		}
	}
	var out []rawFixture
	add := func(pos token.Pos, site string) {
		line := fset.Position(pos).Line
		for _, group := range f.Comments {
			for _, c := range group.List {
				if note, ok := strings.CutPrefix(c.Text, "// Non-Signal fixture: "); ok && strings.TrimSpace(note) != "" &&
					fset.Position(c.Slash).Line == line-1 {
					return
				}
			}
		}
		out = append(out, rawFixture{line, site})
	}
	for _, decl := range f.Decls {
		name := "file scope"
		if fn, ok := decl.(*ast.FuncDecl); ok {
			name = fn.Name.Name
			if testFile && name == "RoundTrip" && fn.Recv != nil {
				receiver := fn.Recv.List[0].Type
				if ptr, ok := receiver.(*ast.StarExpr); ok {
					receiver = ptr.X
				}
				if id, ok := receiver.(*ast.Ident); ok {
					add(fn.Pos(), id.Name+".RoundTrip")
				}
			}
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || httpTest == "" {
				return true
			}
			ctor := ""
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				if id, ok := fn.X.(*ast.Ident); ok && id.Name == httpTest {
					ctor = fn.Sel.Name
				}
			case *ast.Ident:
				if httpTest == "." {
					ctor = fn.Name
				}
			}
			switch ctor {
			case "NewServer", "NewTLSServer", "NewUnstartedServer":
				add(call.Pos(), name+" "+ctor)
			}
			return true
		})
	}
	return out
}

func TestFixtureGuardCatchesNewRawFake(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "example_test.go", `package example
import fake "net/http/httptest"
func bad() { fake.NewServer(handler) }
func good() { egresstest.NewSignalServer(t, auth, handler) }
func (t transport) RoundTrip(r *http.Request) (*http.Response, error) { return nil, nil }
func provider() {
    // Non-Signal fixture: serves only the test provider.
    fake.NewTLSServer(handler)
}`, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	sites := rawFixtures(fset, f, true)
	if len(sites) != 2 || sites[0].site != "bad NewServer" || sites[1].site != "transport.RoundTrip" {
		t.Fatalf("wrong unchecked fixture sites: %v", sites)
	}
}
