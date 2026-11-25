//go:build ignore

// Inventory declarations and constant values in the pinned Go server packages.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"log"
	"os"
	"os/exec"
	"path"
	"strings"
)

const revision = "d07dc723a2926177b4bc20c806d95cb2c3b1c70a"

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: go run inventory.go <go-smb-server git checkout>")
	}
	for _, directory := range []string{"smb/wire", "smb/transport"} {
		inventory(os.Args[1], directory)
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

func inventory(checkout, directory string) {
	positions := token.NewFileSet()
	var files, constantFiles []*ast.File
	for _, name := range strings.Split(git(checkout, "ls-tree", "-z", "--name-only", revision+":"+directory), "\x00") {
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		filename := directory + "/" + name
		file, err := parser.ParseFile(positions, filename, git(checkout, "show", revision+":"+filename), parser.SkipObjectResolution)
		if err != nil {
			log.Fatal(err)
		}
		if file.Name.Name != path.Base(directory) {
			log.Fatalf("unexpected package %s in %s", file.Name, filename)
		}
		files = append(files, file)
		constants := *file
		constants.Decls, constants.Imports = nil, nil
		for _, declaration := range file.Decls {
			if group, ok := declaration.(*ast.GenDecl); ok && group.Tok == token.CONST {
				constants.Decls = append(constants.Decls, group)
			}
		}
		constantFiles = append(constantFiles, &constants)
	}
	if len(files) == 0 {
		log.Fatalf("no production Go files in %s", directory)
	}
	// These constant blocks are self-contained, so type-check them without building the module.
	config := types.Config{}
	pkg, err := config.Check(directory, positions, constantFiles, nil)
	if err != nil {
		log.Fatal(err)
	}
	for _, file := range files {
		emitFile(positions, pkg, file)
	}
}

func emitFile(positions *token.FileSet, pkg *types.Package, file *ast.File) {
	emit := func(kind, owner string, name *ast.Ident) {
		if !name.IsExported() {
			return
		}
		value, valueType := "-", "-"
		if kind == "const" {
			constant := pkg.Scope().Lookup(name.Name).(*types.Const)
			value, valueType = constant.Val().ExactString(), constant.Type().String()
		}
		fmt.Printf("%s\t%s\t%s%s\t%s\t%s\t%s\n", pkg.Name(), kind, owner, name.Name,
			positions.Position(name.Pos()), value, valueType)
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
					if spec.Assign.IsValid() {
						emit("alias", "", spec.Name)
						continue
					}
					emit("type", "", spec.Name)
					switch underlying := spec.Type.(type) {
					case *ast.StructType:
						for _, field := range underlying.Fields.List {
							if len(field.Names) == 0 {
								emit("embedded", spec.Name.Name+".", typeName(field.Type))
							}
							for _, name := range field.Names {
								emit("field", spec.Name.Name+".", name)
							}
						}
					case *ast.InterfaceType:
						for _, method := range underlying.Methods.List {
							for _, name := range method.Names {
								emit("interface method", spec.Name.Name+".", name)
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
	switch node := expression.(type) {
	case *ast.Ident:
		return node
	case *ast.StarExpr:
		return typeName(node.X)
	case *ast.SelectorExpr:
		return node.Sel
	default:
		log.Fatalf("unexpected embedded or receiver type %T", expression)
		return nil
	}
}
