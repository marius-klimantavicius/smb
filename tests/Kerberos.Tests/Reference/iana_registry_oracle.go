// Run from the gokrb5 v8.4.4 module at commit 47cd2e7744531465a983bf457bac38e6ad8f4684.
// GOWORK=off GOTOOLCHAIN=go1.22.2 go -C /path/to/gokrb5/v8 run /path/to/smb/tests/Kerberos.Tests/Reference/iana_registry_oracle.go
// Compare stdout with iana-registry.txt or redirect it there to regenerate.
package main

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"math"
	"path/filepath"
	"sort"

	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
)

func main() {
	errorCodes := map[int32]bool{math.MinInt32: true, math.MaxInt32: true}
	for code := int32(-1); code <= 77; code++ {
		errorCodes[code] = true // Includes all reserved gaps and the neighbors of the assigned range.
	}
	checker := types.Config{Importer: importer.Default(), IgnoreFuncBodies: true}
	err := filepath.WalkDir("iana", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.IsDir() {
			return err
		}
		pkg, err := build.Default.ImportDir(path, 0)
		if _, empty := err.(*build.NoGoError); empty {
			return nil
		}
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		var files []*ast.File
		for _, name := range pkg.GoFiles {
			file, err := parser.ParseFile(fset, filepath.Join(path, name), nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			files = append(files, file)
		}
		path = filepath.ToSlash(path)
		info := &types.Info{Types: make(map[ast.Expr]types.TypeAndValue)}
		checked, err := checker.Check(path, fset, files, info)
		if err != nil {
			return err
		}
		for _, name := range checked.Scope().Names() {
			object := checked.Scope().Lookup(name)
			if !object.Exported() {
				continue
			}
			switch path + "." + name {
			case "iana/errorcode.Lookup", "iana/etypeID.ETypesByName", "iana/etypeID.EtypeSupported":
				continue
			}
			value, ok := object.(*types.Const)
			if !ok || value.Val().Kind() != constant.Int {
				return fmt.Errorf("unhandled public IANA symbol %s.%s", path, name)
			}
			fmt.Printf("const\t%s\t%s\t%s\t%s\n", path, name, value.Type(), value.Val().ExactString())
		}
		if path == "iana/errorcode" {
			for _, file := range files {
				ast.Inspect(file, func(node ast.Node) bool {
					spec, ok := node.(*ast.ValueSpec)
					if !ok || spec.Names[0].Name != "errorcodeLookup" {
						return true
					}
					table := spec.Values[0].(*ast.CompositeLit)
					for _, entry := range table.Elts {
						key := entry.(*ast.KeyValueExpr).Key
						code, exact := constant.Int64Val(info.Types[key].Value)
						if !exact || code < math.MinInt32 || code > math.MaxInt32 {
							panic("non-int32 key in errorcodeLookup")
						}
						errorCodes[int32(code)] = true
					}
					return false
				})
			}
		}
		return nil
	})
	if err != nil {
		panic(err)
	}

	names := []string{"", "AES128-CTS", " aes128-cts", "aes128-cts ", "dsawithsha1-cmsoid", "unknown-etype"}
	for name := range etypeID.ETypesByName {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := ""
		if id, ok := etypeID.ETypesByName[name]; ok {
			value = fmt.Sprint(id)
		}
		fmt.Printf("etype\t%s\t%s\t%d\n", name, value, etypeID.EtypeSupported(name))
	}

	codes := make([]int, 0, len(errorCodes))
	for code := range errorCodes {
		codes = append(codes, int(code))
	}
	sort.Ints(codes)
	for _, code := range codes {
		fmt.Printf("error\t%d\t%s\n", code, errorcode.Lookup(int32(code)))
	}
}
