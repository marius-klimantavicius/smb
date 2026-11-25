// Inventory the v8 module from a clean extraction of the pinned Git tree.
package main

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func name(e ast.Expr) *ast.Ident {
	switch n := e.(type) {
	case *ast.Ident:
		return n
	case *ast.StarExpr:
		return name(n.X)
	case *ast.SelectorExpr:
		return n.Sel
	default:
		panic(fmt.Sprintf("unexpected receiver or embedding %T", e))
	}
}

// Private named types can appear in public signatures and exported fields (for
// example Keytab.Entries). Follow only those paths, never a private field or body.
func reachableTypes(files []*ast.File) map[string]bool {
	types := make(map[string]ast.Expr)
	methods := make(map[string][]ast.Expr)
	var roots []ast.Expr
	for _, file := range files {
		for _, decl := range file.Decls {
			switch x := decl.(type) {
			case *ast.FuncDecl:
				if !x.Name.IsExported() {
					continue
				}
				if x.Recv == nil {
					roots = append(roots, x.Type)
				} else {
					receiver := name(x.Recv.List[0].Type).Name
					methods[receiver] = append(methods[receiver], x.Type)
				}
			case *ast.GenDecl:
				for _, item := range x.Specs {
					switch spec := item.(type) {
					case *ast.TypeSpec:
						types[spec.Name.Name] = spec.Type
						if spec.Name.IsExported() {
							roots = append(roots, spec.Name)
						}
					case *ast.ValueSpec:
						for _, id := range spec.Names {
							if id.IsExported() {
								if spec.Type != nil {
									roots = append(roots, spec.Type)
								} else {
									roots = append(roots, spec.Values...)
								}
								break
							}
						}
					}
				}
			}
		}
	}
	seen := make(map[string]bool)
	var visit func(ast.Node) bool
	visit = func(node ast.Node) bool {
		switch x := node.(type) {
		case *ast.SelectorExpr:
			return false // imported package type
		case *ast.Ident:
			if body, ok := types[x.Name]; ok && !seen[x.Name] {
				seen[x.Name] = true
				ast.Inspect(body, visit)
				for _, method := range methods[x.Name] {
					ast.Inspect(method, visit)
				}
			}
		case *ast.StructType:
			for _, f := range x.Fields.List {
				if len(f.Names) == 0 {
					ast.Inspect(f.Type, visit)
					continue
				}
				for _, id := range f.Names {
					if id.IsExported() {
						ast.Inspect(f.Type, visit)
						break
					}
				}
			}
			return false
		case *ast.Field:
			ast.Inspect(x.Type, visit)
			return false
		}
		return true
	}
	for _, root := range roots {
		ast.Inspect(root, visit)
	}
	return seen
}

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: inventory <extracted v8 directory>")
	}
	root := os.Args[1]
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "linux", "amd64", false
	positions := token.NewFileSet()
	files := make(map[string][]*ast.File)
	var rows []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		pkg := filepath.ToSlash(filepath.Dir(rel))
		context := ctx
		if pkg == "examples" {
			context.BuildTags = []string{"examples"}
		}
		included, err := context.MatchFile(filepath.Dir(path), d.Name())
		if err != nil {
			return err
		}
		if !included {
			return fmt.Errorf("unreviewed build constraint: %s", rel)
		}
		file, err := parser.ParseFile(positions, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		// The example files are five separate commands with conflicting main functions.
		if pkg == "examples" {
			pkg += "/" + d.Name()
		}
		files[pkg] = append(files[pkg], file)
		fmt.Fprintf(os.Stderr, "%s\t%s\n", pkg, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		log.Fatal(err)
	}
	for pkg, group := range files {
		reachable := reachableTypes(group)
		for _, file := range group {
			rel, err := filepath.Rel(root, positions.Position(file.Pos()).Filename)
			if err != nil {
				log.Fatal(err)
			}
			emit := func(kind, owner string, id *ast.Ident) {
				if id.IsExported() {
					rows = append(rows, fmt.Sprintf("%s\t%s%s\t%s\tv8/%s:%d", pkg, owner, id.Name, kind, filepath.ToSlash(rel), positions.Position(id.Pos()).Line))
				}
			}
			inventory(file, reachable, emit)
		}
	}
	sort.Strings(rows)
	for _, row := range rows {
		fmt.Println(row)
	}
}

type emitSymbol func(kind, owner string, id *ast.Ident)

func inventory(file *ast.File, reachable map[string]bool, emit emitSymbol) {
	for _, decl := range file.Decls {
		switch x := decl.(type) {
		case *ast.FuncDecl:
			if x.Recv == nil {
				emit("func", "", x.Name)
			} else if r := name(x.Recv.List[0].Type); reachable[r.Name] {
				emit("method", r.Name+".", x.Name)
			}
		case *ast.GenDecl:
			for _, item := range x.Specs {
				switch spec := item.(type) {
				case *ast.ValueSpec:
					for _, id := range spec.Names {
						emit(x.Tok.String(), "", id)
					}
				case *ast.TypeSpec:
					if reachable[spec.Name.Name] {
						inventoryType(spec, emit)
					}
				}
			}
		}
	}
}

func inventoryType(spec *ast.TypeSpec, emit emitSymbol) {
	emit("type", "", spec.Name)
	kind := "field"
	var fields *ast.FieldList
	switch body := spec.Type.(type) {
	case *ast.StructType:
		fields = body.Fields
	case *ast.InterfaceType:
		fields = body.Methods
		kind = "interface method"
	default:
		return
	}
	owner := spec.Name.Name + "."
	for _, field := range fields.List {
		if len(field.Names) == 0 {
			emit("embedded", owner, name(field.Type))
		}
		for _, id := range field.Names {
			emit(kind, owner, id)
		}
	}
}
