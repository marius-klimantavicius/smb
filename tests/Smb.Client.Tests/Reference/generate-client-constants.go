// Run from a disposable go-smb2 checkout under cmd/client-constants.
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func main() {
	names, err := constantNames()
	if err != nil {
		log.Fatal(err)
	}
	output, err := evaluate(names)
	if err != nil {
		log.Fatal(err)
	}

	if len(os.Args) == 1 {
		fmt.Print(string(output))
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "csharp" {
		emitCSharp(output)
		return
	}
	log.Fatal("usage: client-constants [csharp]")
}

func constantNames() ([]string, error) {
	var names []string
	files := token.NewFileSet()
	for _, name := range []string{"const.go", "fscc.go"} {
		file, err := parser.ParseFile(files, filepath.Join("internal", "smb2", name), nil, 0)
		if err != nil {
			return nil, err
		}
		for _, decl := range file.Decls {
			group, ok := decl.(*ast.GenDecl)
			if !ok || group.Tok != token.CONST {
				continue
			}
			for _, item := range group.Specs {
				for _, ident := range item.(*ast.ValueSpec).Names {
					r, _ := utf8.DecodeRuneInString(ident.Name)
					if unicode.IsUpper(r) {
						names = append(names, ident.Name)
					}
				}
			}
		}
	}
	sort.Strings(names)
	return names, nil
}

func evaluate(names []string) ([]byte, error) {
	dir, err := os.MkdirTemp(".", "client-const-eval-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	var src bytes.Buffer
	src.WriteString("package main\nimport (\"fmt\"; w \"github.com/hirochachacha/go-smb2/internal/smb2\")\nfunc main(){\n")
	for _, name := range names {
		switch name {
		case "MAGIC", "MAGIC2":
			fmt.Fprintf(&src, "fmt.Printf(%q,w.%s)\n", name+"\tstring\t%x\n", name)
		default:
			fmt.Fprintf(&src, "fmt.Printf(%q,uint64(w.%s))\n", name+"\tnumber\t%x\n", name)
		}
	}
	src.WriteString("}\n")
	path := filepath.Join(dir, "main.go")
	if err := os.WriteFile(path, src.Bytes(), 0600); err != nil {
		return nil, err
	}
	command := exec.Command("go", "run", path)
	command.Stderr = os.Stderr
	return command.Output()
}

func emitCSharp(output []byte) {
	fmt.Print("// Numeric aliases and protocol signatures from go-smb2 v1.1.0 internal/smb2.\n")
	fmt.Print("namespace Smb.Client;\n\ninternal static class ClientWireConstants\n{\n")
	for _, row := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		fields := strings.Split(row, "\t")
		if fields[1] == "number" {
			fmt.Printf("    internal const ulong %s = 0x%s;\n", fields[0], fields[2])
			continue
		}
		var signature strings.Builder
		for i := 0; i < len(fields[2]); i += 2 {
			value, err := strconv.ParseUint(fields[2][i:i+2], 16, 8)
			if err != nil {
				log.Fatal(err)
			}
			fmt.Fprintf(&signature, "\\u%04x", value)
		}
		fmt.Printf("    internal const string %s = \"%s\";\n", fields[0], signature.String())
	}
	fmt.Print("}\n")
}
