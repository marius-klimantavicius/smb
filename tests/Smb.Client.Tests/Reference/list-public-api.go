//go:build ignore

// List declarations in the pinned go-smb2 root package that consumers can name.
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"slices"
	"strings"
)

func main() {
	go115 := flag.Bool("go115", false, "use Go 1.15 release tags")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("usage: go run list-public-api.go [-go115] <go-smb2-checkout>")
	}
	dir := flag.Arg(0)
	context := build.Default
	if *go115 {
		context.ReleaseTags = context.ReleaseTags[:slices.Index(context.ReleaseTags, "go1.16")]
	}
	files := token.NewFileSet()
	packages, err := parser.ParseDir(files, dir, func(file fs.FileInfo) bool {
		if strings.HasSuffix(file.Name(), "_test.go") {
			return false
		}
		matched, err := context.MatchFile(dir, file.Name())
		if err != nil {
			log.Fatal(err)
		}
		return matched
	}, parser.SkipObjectResolution)
	if err != nil {
		log.Fatal(err)
	}
	root := packages["smb2"]
	if root == nil || len(packages) != 1 {
		log.Fatal("expected the root smb2 package")
	}
	var inventory []string
	add := func(kind, name string) {
		inventory = append(inventory, kind+"\t"+name)
	}
	for _, file := range root.Files {
		for _, declaration := range file.Decls {
			switch d := declaration.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil {
					add("func", d.Name.Name)
					continue
				}
				receiver := typeName(d.Recv.List[0].Type)
				if ast.IsExported(receiver) {
					add("method", receiver+"."+d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						name := s.Name.Name
						if s.Assign.IsValid() {
							add("alias", name+" = "+typeName(s.Type))
							continue
						}
						add("type", name)
						switch underlying := s.Type.(type) {
						case *ast.StructType:
							for _, field := range underlying.Fields.List {
								if len(field.Names) == 0 && ast.IsExported(typeName(field.Type)) {
									add("field", name+"."+typeName(field.Type))
								}
								for _, member := range field.Names {
									if member.IsExported() {
										add("field", name+"."+member.Name)
									}
								}
							}
						case *ast.InterfaceType:
							for _, method := range underlying.Methods.List {
								for _, member := range method.Names {
									if member.IsExported() {
										add("interface method", name+"."+member.Name)
									}
								}
							}
						}
					case *ast.ValueSpec:
						for _, name := range s.Names {
							if name.IsExported() {
								add(d.Tok.String(), name.Name)
							}
						}
					}
				}
			}
		}
	}
	slices.Sort(inventory)
	for _, entry := range inventory {
		fmt.Println(entry)
	}
}

func typeName(expression ast.Expr) string {
	switch expression := expression.(type) {
	case *ast.Ident:
		return expression.Name
	case *ast.StarExpr:
		return typeName(expression.X)
	case *ast.SelectorExpr:
		return expression.Sel.Name
	}
	return ""
}
