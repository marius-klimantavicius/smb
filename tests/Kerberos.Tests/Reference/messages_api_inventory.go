// Command messages_api_inventory inventories the pinned gokrb5 messages package.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"os"
	"os/exec"
	"strings"
)

const revision = "47cd2e7744531465a983bf457bac38e6ad8f4684"

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: go run messages_api_inventory.go <gokrb5 git checkout>")
	}
	checkout := os.Args[1]
	for _, path := range strings.Split(git(checkout, "ls-tree", "-r", "-z", "--name-only", revision, "--", "v8/messages"), "\x00") {
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			continue
		}
		inventory(path, git(checkout, "show", revision+":"+path))
	}
}

func git(checkout string, args ...string) string {
	command := exec.Command("git", append([]string{"--no-replace-objects", "-C", checkout}, args...)...)
	output, err := command.Output()
	if err != nil {
		if failure, ok := err.(*exec.ExitError); ok {
			log.Fatalf("git %q: %v: %s", args, err, failure.Stderr)
		}
		log.Fatal(err)
	}
	return string(output)
}

func inventory(path, source string) {
	positions := token.NewFileSet()
	file, err := parser.ParseFile(positions, path, source, parser.SkipObjectResolution)
	if err != nil {
		log.Fatal(err)
	}
	emit := func(kind, owner string, name *ast.Ident) {
		if name.IsExported() {
			fmt.Printf("%s\t%s%s\t%s:%d\n", kind, owner, name.Name, path, positions.Position(name.Pos()).Line)
		}
	}
	for _, declaration := range file.Decls {
		switch decl := declaration.(type) {
		case *ast.FuncDecl:
			if decl.Recv == nil {
				emit("func", "", decl.Name)
			} else if receiver := typeName(decl.Recv.List[0].Type); receiver.IsExported() {
				emit("method", receiver.Name+".", decl.Name)
			}
		case *ast.GenDecl:
			for _, specification := range decl.Specs {
				switch spec := specification.(type) {
				case *ast.TypeSpec:
					if !spec.Name.IsExported() {
						continue
					}
					emit("type", "", spec.Name)
					if structure, ok := spec.Type.(*ast.StructType); ok {
						for _, field := range structure.Fields.List {
							if len(field.Names) == 0 {
								emit("embedded", spec.Name.Name+".", typeName(field.Type))
								continue
							}
							for _, name := range field.Names {
								emit("field", spec.Name.Name+".", name)
							}
						}
					}
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						emit(decl.Tok.String(), "", name)
					}
				}
			}
		}
	}
}

func typeName(expression ast.Expr) *ast.Ident {
	if pointer, ok := expression.(*ast.StarExpr); ok {
		expression = pointer.X
	}
	switch node := expression.(type) {
	case *ast.Ident:
		return node
	case *ast.SelectorExpr:
		return node.Sel
	default:
		log.Fatalf("unexpected embedded or receiver type %T", expression)
		return nil
	}
}
