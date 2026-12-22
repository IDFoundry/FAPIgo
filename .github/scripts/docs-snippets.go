//go:build ignore

// Command docs-snippets checks the Go blocks in the documentation
// (GETTING_STARTED.md, README.md and every Markdown file under docs/)
// against the current API, so a renamed function, a removed field or a
// changed signature fails CI instead of reaching a reader.
//
// Each ```go block is type-checked with go/types against this checkout
// (and sqlstore's, from its own module). Most blocks are fragments, so
// the block is wrapped first: lines starting at column one with func or
// type become package-level declarations, an import block becomes the
// file's imports, and every other line goes into a function body. Each
// pkg.Name a block uses for one of this repository's packages, or a
// common standard-library one, is imported for it. A name the block uses
// without declaring it is given its usual type when it's one of the
// conventional names below (ctx, w, r, srv, c, ...), and otherwise left
// undefined, with everything depending on it unchecked: go/types reports
// nothing further about an invalid operand. Every other error is
// reported, at its line in the Markdown file: an unknown field in a
// struct literal, a wrong argument count, a method that doesn't exist.
// Unused variables and imports, an unused value (a struct literal shown
// for its fields), a member of a type the block declares as a stand-in,
// and return statements that don't match the wrapper's signature, are
// ignored.
//
// Every pkg.Name and pkg.Type.Member in a block's comments is checked
// too: the name must exist, exported, and the member must be a field or
// method of the type.
//
// A block that is deliberately not Go as written (it elides code with
// "..." outside a comment, say) opts out of type-checking with a marker
// on the line before its fence; the rest of the line says why:
//
//	<!-- docs-snippets: partial: elides the handler's other cases -->
//
// Its pkg.Name references are still checked, in code and comments
// alike. A partial block that type-checks fails the run, so a marker
// can't outlive its reason.
//
// Run from the repository root:
//
//	go run .github/scripts/docs-snippets.go               # every document
//	go run .github/scripts/docs-snippets.go -v docs/guides # these, listing each block
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
)

const (
	modulePath = "go.idfoundry.dev/fapigo"
	httpPath   = "net/http"
)

// How a block was checked: in full, or, for one carrying the marker of
// the same name, its pkg.Name references only.
const (
	typeChecked = "type-checked"
	partial     = "partial"
)

// The standard-library packages a block may use without importing them,
// by the name it uses. A block importing one explicitly can use any.
var stdlib = map[string]string{
	"base64":   "encoding/base64",
	"bytes":    "bytes",
	"context":  "context",
	"crypto":   "crypto",
	"ecdsa":    "crypto/ecdsa",
	"ed25519":  "crypto/ed25519",
	"elliptic": "crypto/elliptic",
	"errors":   "errors",
	"fmt":      "fmt",
	"hex":      "encoding/hex",
	"http":     httpPath,
	"httptest": "net/http/httptest",
	"io":       "io",
	"json":     "encoding/json",
	"log":      "log",
	"mldsa":    "crypto/mldsa",
	"netip":    "net/netip",
	"os":       "os",
	"pem":      "encoding/pem",
	"rand":     "crypto/rand",
	"rsa":      "crypto/rsa",
	"sha256":   "crypto/sha256",
	"slog":     "log/slog",
	"sql":      "database/sql",
	"strings":  "strings",
	"sync":     "sync",
	"time":     "time",
	"tls":      "crypto/tls",
	"url":      "net/url",
	"x509":     "crypto/x509",
}

// Names the documentation uses for one thing throughout. A block that
// uses one without declaring it (srv, built in an earlier block) gets it
// as a parameter of the function wrapping its statements, so what the
// block does with it is checked too; a block declaring the name itself
// shadows the parameter. Names used for different things in different
// blocks (cfg, deps) aren't listed: they stay undefined.
var conventions = map[string]struct{ path, typ string }{
	"ctx":       {"context", "Context"},
	"w":         {httpPath, "ResponseWriter"},
	"r":         {httpPath, "*Request"},
	"mux":       {httpPath, "*ServeMux"},
	"srv":       {modulePath + "/server", "*Server"},
	"serverCfg": {modulePath + "/server", "Config"},
	"c":         {modulePath + "/client", "*Client"},
	"clientCfg": {modulePath + "/client", "Config"},
	"verifier":  {modulePath + "/resource", "*Verifier"},
}

type block struct {
	file   string // relative to the repository root
	line   int    // the Markdown line of the block's first line of code
	src    string // the code, with the fence's indentation removed
	marker string // the docs-snippets marker's keyword, or ""
	reason string // the rest of the marker's line
	mline  int    // the marker's line
}

type problem struct {
	file string
	line int
	msg  string
}

func main() {
	verbose := flag.Bool("v", false, "list every block and how it was checked")
	flag.Parse()

	paths := flag.Args()
	if len(paths) == 0 {
		paths = []string{"GETTING_STARTED.md", "README.md", "docs"}
	}
	files, err := markdownFiles(paths)
	if err != nil {
		fail(err)
	}

	blocks, problems, err := extractAll(files)
	if err != nil {
		fail(err)
	}
	c, err := newChecker(blocks)
	if err != nil {
		fail(err)
	}

	count := map[string]int{} // by how they were checked
	for _, b := range blocks {
		ps, how := c.check(b)
		problems = append(problems, ps...)
		count[how]++
		if *verbose {
			printBlock(b, how, len(ps))
		}
	}

	sort.SliceStable(problems, func(i, j int) bool {
		if problems[i].file != problems[j].file {
			return problems[i].file < problems[j].file
		}
		return problems[i].line < problems[j].line
	})
	for _, p := range problems {
		fmt.Printf("%s:%d: %s\n", p.file, p.line, p.msg)
	}
	fmt.Printf("docs-snippets: %d Go blocks in %d files: %d type-checked, %d partial (identifiers only); %d problem(s)\n",
		len(blocks), len(files), count[typeChecked], count[partial], len(problems))
	if len(problems) > 0 {
		os.Exit(1)
	}
}

// printBlock prints how b was checked and how many problems it has.
func printBlock(b block, how string, problems int) {
	status := how
	if b.reason != "" {
		status += " (" + b.reason + ")"
	}
	if problems > 0 {
		status += fmt.Sprintf(", %d problem(s)", problems)
	}
	fmt.Printf("%s:%d: %s\n", b.file, b.line, status)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "docs-snippets:", err)
	os.Exit(2)
}

// markdownFiles expands the paths given (files, or directories walked
// for *.md) into a sorted list of Markdown files.
func markdownFiles(paths []string) ([]string, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, filepath.ToSlash(p))
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, ".md") {
				files = append(files, filepath.ToSlash(path))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

var (
	fenceOpen = regexp.MustCompile("^( *)(`{3,}|~{3,})[ \t]*([^ \t`]*)")
	markerRe  = regexp.MustCompile(`^\s*<!--\s*docs-snippets:\s*([a-z-]+)\s*:?\s*(.*?)\s*-->\s*$`)
)

// extractAll returns the Go blocks of every file.
func extractAll(files []string) ([]block, []problem, error) {
	var blocks []block
	var problems []problem
	for _, f := range files {
		bs, ps, err := extract(f)
		if err != nil {
			return nil, nil, err
		}
		blocks = append(blocks, bs...)
		problems = append(problems, ps...)
	}
	return blocks, problems, nil
}

// extract returns the Go blocks of one Markdown file.
func extract(file string) ([]block, []problem, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	lines := strings.Split(string(data), "\n")
	var blocks []block
	var problems []problem
	for i := 0; i < len(lines); i++ {
		m := fenceOpen.FindStringSubmatch(lines[i])
		if m == nil {
			continue
		}
		indent, fence, lang := len(m[1]), m[2], m[3]
		end := fenceEnd(lines, i+1, fence)
		if end == len(lines) {
			problems = append(problems, problem{file, i + 1, "code fence never closed"})
			break
		}
		if lang == "go" || lang == "golang" {
			b := block{file: file, line: i + 2, src: unindent(lines[i+1:end], indent)}
			b.marker, b.reason, b.mline = markerBefore(lines, i)
			if b.marker != "" && b.marker != partial {
				problems = append(problems, problem{file, b.mline, fmt.Sprintf("unknown docs-snippets marker %q (the only one is \"partial\")", b.marker)})
			}
			blocks = append(blocks, b)
		}
		i = end
	}
	return blocks, problems, nil
}

// fenceEnd returns the index of the first line from start on that
// closes fence, or len(lines).
func fenceEnd(lines []string, start int, fence string) int {
	for i := start; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if strings.HasPrefix(t, fence) && strings.Trim(t, fence[:1]) == "" {
			return i
		}
	}
	return len(lines)
}

// unindent joins a block's lines, removing from each up to the fence's
// indentation (a block inside a list item), never a tab of the code's
// own.
func unindent(lines []string, indent int) string {
	var src strings.Builder
	for _, l := range lines {
		n := 0
		for n < indent && n < len(l) && l[n] == ' ' {
			n++
		}
		src.WriteString(l[n:])
		src.WriteByte('\n')
	}
	return src.String()
}

// markerBefore returns the keyword, reason and Markdown line of the
// marker on the last non-blank line before the fence at index i, or
// zero values if that line isn't one.
func markerBefore(lines []string, i int) (keyword, reason string, line int) {
	j := prevNonBlank(lines, i)
	if j < 0 {
		return "", "", 0
	}
	m := markerRe.FindStringSubmatch(lines[j])
	if m == nil {
		return "", "", 0
	}
	return m[1], m[2], j + 1
}

func prevNonBlank(lines []string, i int) int {
	for j := i - 1; j >= 0; j-- {
		if strings.TrimSpace(lines[j]) != "" {
			return j
		}
	}
	return -1
}

// loadPackages lists this repository's public packages and returns
// their names (with the standard-library ones blocks may use) and the
// export data of every package they need, built by go list.
func loadPackages(imported []string) (map[string]string, map[string]string, error) {
	names := map[string]string{}
	for name, path := range stdlib {
		names[name] = path
	}
	out, err := goCmd(".", "list", "-f", "{{.Name}} {{.ImportPath}}", "./...")
	if err != nil {
		return nil, nil, err
	}
	var roots []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		name, path, _ := strings.Cut(line, " ")
		rel := strings.TrimPrefix(strings.TrimPrefix(path, modulePath), "/")
		if internalOrCommand(rel) || name == "main" {
			continue
		}
		if prev, ok := names[name]; ok && !strings.HasPrefix(prev, modulePath) {
			return nil, nil, fmt.Errorf("package %s is named %s, like the standard library's %s: give the checker a rule for it", path, name, prev)
		}
		names[name] = path
		roots = append(roots, path)
	}
	for _, path := range stdlib {
		roots = append(roots, path)
	}
	roots = append(roots, imported...)
	sort.Strings(roots)
	roots = slices.Compact(roots)

	exports := map[string]string{}
	if err := listExports(".", roots, exports); err != nil {
		return nil, nil, err
	}
	// sqlstore is a module of its own, building against this checkout
	// through its replace directive.
	if _, err := os.Stat("sqlstore/go.mod"); err == nil {
		names["sqlstore"] = modulePath + "/sqlstore"
		if err := listExports("sqlstore", []string{modulePath + "/sqlstore"}, exports); err != nil {
			return nil, nil, err
		}
	}
	return names, exports, nil
}

func internalOrCommand(rel string) bool {
	for _, part := range strings.Split(rel, "/") {
		switch part {
		case "internal", "cmd", "conformance", "interop", "examples", "testdata":
			return true
		}
	}
	return false
}

// listExports adds the export data files of pkgs and their
// dependencies, built in dir's module, to exports (keeping any entry
// already there).
func listExports(dir string, pkgs []string, exports map[string]string) error {
	args := append([]string{"list", "-export", "-deps", "-f", "{{.ImportPath}}\t{{.Export}}"}, pkgs...)
	out, err := goCmd(dir, args...)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		path, file, _ := strings.Cut(sc.Text(), "\t")
		if _, ok := exports[path]; !ok && file != "" {
			exports[path] = file
		}
	}
	return sc.Err()
}

func goCmd(dir string, args ...string) (string, error) {
	// The go command running this one, so the packages are built with
	// the same toolchain whatever PATH holds.
	goBin := "go"
	if root := runtime.GOROOT(); root != "" {
		goBin = filepath.Join(root, "bin", "go")
	}
	cmd := exec.Command(goBin, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go %s (in %s): %v\n%s", strings.Join(args, " "), dir, err, stderr.String())
	}
	return string(out), nil
}

type checker struct {
	names map[string]string // package name -> import path
	fset  *token.FileSet
	imp   types.Importer
}

// newChecker returns a checker for blocks, with every package they may
// use loaded.
func newChecker(blocks []block) (*checker, error) {
	names, exports, err := loadPackages(importedPaths(blocks))
	if err != nil {
		return nil, err
	}
	c := &checker{
		names: names,
		fset:  token.NewFileSet(),
	}
	c.imp = importer.ForCompiler(c.fset, "gc", func(path string) (io.ReadCloser, error) {
		file, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(file)
	})
	return c, nil
}

// importedPaths lists the standard-library packages blocks import
// themselves, whose export data is needed beside that of the ones they
// may use without importing.
func importedPaths(blocks []block) []string {
	var imported []string
	for _, b := range blocks {
		specs, _, _ := explicitImports(b.src)
		for _, spec := range specs {
			if path := strings.Trim(spec.Path.Value, `"`); !thirdParty(path) && !strings.HasPrefix(path, modulePath) {
				imported = append(imported, path)
			}
		}
	}
	return imported
}

// check returns the block's problems, and typeChecked or partial.
func (c *checker) check(b block) ([]problem, string) {
	if b.marker == partial {
		ps := c.checkRefs(b, b.src, b.line)
		if errs, err := c.typeCheck(b); err == nil && len(errs) == 0 {
			ps = append(ps, problem{b.file, b.mline, "this block type-checks: remove its docs-snippets partial marker"})
		}
		return ps, partial
	}
	errs, err := c.typeCheck(b)
	if err != nil {
		return []problem{{b.file, b.line, err.Error()}}, typeChecked
	}
	return errs, typeChecked
}

type lineKind int

const (
	kindNone lineKind = iota
	kindStmt
	kindImport
	kindDecl
	kindVar // var or const at column one: a declaration beside funcs and types, else a statement
)

// classify sorts the block's lines into imports, package-level
// declarations and statements, by the first token of each top-level
// statement or declaration. It reports whether the block is a whole
// file (it starts with a package clause).
func classify(src string) ([]lineKind, bool) {
	nLines := strings.Count(src, "\n") + 1
	kinds := make([]lineKind, nLines+1) // 1-based
	fset := token.NewFileSet()
	file := fset.AddFile("", -1, len(src))
	var s scanner.Scanner
	s.Init(file, []byte(src), nil, 0)

	depth, atStart, cur := 0, true, kindStmt
	for {
		pos, tok, _ := s.Scan()
		if tok == token.EOF {
			break
		}
		p := fset.Position(pos)
		if atStart && tok != token.SEMICOLON {
			atStart = false
			if p.Column == 1 && tok == token.PACKAGE {
				return nil, true
			}
			cur = startKind(tok, p.Column)
		}
		if kinds[p.Line] == kindNone {
			kinds[p.Line] = cur
		}
		depth += nesting(tok)
		if tok == token.SEMICOLON && depth == 0 {
			atStart = true
		}
	}

	settleVars(kinds)
	settleBlankLines(kinds)
	return kinds[1:], false
}

// startKind is the kind of a top-level statement or declaration whose
// first token is tok, at column.
func startKind(tok token.Token, column int) lineKind {
	if column != 1 {
		return kindStmt
	}
	switch tok {
	case token.IMPORT:
		return kindImport
	case token.FUNC, token.TYPE:
		return kindDecl
	case token.VAR, token.CONST:
		return kindVar
	}
	return kindStmt
}

// nesting is the change tok makes to the depth of brackets.
func nesting(tok token.Token) int {
	switch tok {
	case token.LPAREN, token.LBRACE, token.LBRACK:
		return 1
	case token.RPAREN, token.RBRACE, token.RBRACK:
		return -1
	}
	return 0
}

// settleVars makes each kindVar line a declaration if the block has
// any, and a statement if not.
func settleVars(kinds []lineKind) {
	settled := kindStmt
	if slices.Contains(kinds, kindDecl) {
		settled = kindDecl
	}
	for i, k := range kinds {
		if k == kindVar {
			kinds[i] = settled
		}
	}
}

// settleBlankLines gives each blank or comment-only line of kinds
// (1-based) the kind of the code after it (a doc comment goes with its
// declaration), or, at the end, a statement's.
func settleBlankLines(kinds []lineKind) {
	next := kindStmt
	for i := len(kinds) - 1; i >= 1; i-- {
		if kinds[i] == kindNone {
			kinds[i] = next
		} else {
			next = kinds[i]
		}
	}
}

// wrap turns the block into a Go file, with //line directives so every
// position maps back to the Markdown file.
func (c *checker) wrap(b block, dropImports, given map[string]bool) (string, error) {
	kinds, isFile := classify(b.src)
	if isFile {
		return fmt.Sprintf("//line %s:%d\n%s", b.file, b.line, b.src), nil
	}

	specs, importLine, err := explicitImports(b.src)
	if err != nil {
		return "", err
	}
	imports, importDecls := c.ownImports(specs)

	var out strings.Builder
	out.WriteString("package snippet\n\n")
	if len(specs) > 0 {
		fmt.Fprintf(&out, "//line %s:%d\n%s", b.file, b.line+importLine, importDecls)
	}
	out.WriteString("//line generated-imports.go:1\n")
	for _, name := range c.autoImports(b.src, imports, dropImports) {
		fmt.Fprintf(&out, "import %s %q\n", name, c.names[name])
	}
	paramImports, params := parameters(given)
	out.WriteString(paramImports)
	writeRuns(&out, b, kinds, kindDecl)
	// The statements in a block of their own, so one declaring a
	// parameter's name shadows it.
	fmt.Fprintf(&out, "//line generated-wrapper.go:1\nfunc _(%s) {\n{\n", params)
	writeRuns(&out, b, kinds, kindStmt)
	out.WriteString("//line generated-wrapper.go:3\n}\n}\n")
	return out.String(), nil
}

// ownImports returns the block's own imports, by name, and their
// declarations, but for a blank import of a package outside this module
// and the standard library (a database driver), which has nothing to
// check.
func (c *checker) ownImports(specs []*ast.ImportSpec) (map[string]string, string) {
	imports := map[string]string{} // name -> path
	var decls strings.Builder
	for _, spec := range specs {
		path := strings.Trim(spec.Path.Value, `"`)
		name := ""
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if name == "_" && thirdParty(path) {
			continue
		}
		if name == "" {
			name = c.packageName(path)
		}
		imports[name] = path
		fmt.Fprintf(&decls, "import %s %q\n", name, path)
	}
	return imports, decls.String()
}

// autoImports lists, sorted, the pkg of every pkg.Name selector in src
// that names a known package the block doesn't import itself (imports),
// but for those in drop.
func (c *checker) autoImports(src string, imports map[string]string, drop map[string]bool) []string {
	var names []string
	for _, m := range selectorRe.FindAllStringSubmatch(stripComments(src), -1) {
		if _, ok := c.names[m[1]]; ok && imports[m[1]] == "" && !drop[m[1]] {
			names = append(names, m[1])
		}
	}
	sort.Strings(names)
	return slices.Compact(names)
}

// parameters returns the conventional names the block uses without
// declaring them (given) as a parameter list, and the imports of their
// packages, under names of their own.
func parameters(given map[string]bool) (imports, list string) {
	var decls strings.Builder
	var params []string
	aliased := map[string]bool{}
	for name := range given {
		conv := conventions[name]
		alias := "snippet_" + conv.path[strings.LastIndex(conv.path, "/")+1:]
		if !aliased[alias] {
			aliased[alias] = true
			fmt.Fprintf(&decls, "import %s %q\n", alias, conv.path)
		}
		star := ""
		typ := conv.typ
		if strings.HasPrefix(typ, "*") {
			star, typ = "*", typ[1:]
		}
		params = append(params, fmt.Sprintf("%s %s%s.%s", name, star, alias, typ))
	}
	sort.Strings(params)
	return decls.String(), strings.Join(params, ", ")
}

// writeRuns writes b's lines of the kind wanted, a //line directive
// before each run of them.
func writeRuns(out *strings.Builder, b block, kinds []lineKind, want lineKind) {
	lines := strings.Split(b.src, "\n")
	for i := 0; i < len(lines); {
		if kinds[i] != want {
			i++
			continue
		}
		fmt.Fprintf(out, "//line %s:%d\n", b.file, b.line+i)
		for ; i < len(lines) && kinds[i] == want; i++ {
			out.WriteString(lines[i])
			out.WriteByte('\n')
		}
	}
}

// explicitImports parses the import declarations of a block that isn't
// a whole file, and returns them with the index of the first one's line.
func explicitImports(src string) ([]*ast.ImportSpec, int, error) {
	kinds, isFile := classify(src)
	if isFile {
		f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ImportsOnly)
		if err != nil {
			return nil, 0, nil // reported when the block is parsed
		}
		return f.Imports, 0, nil
	}
	var text strings.Builder
	first := -1
	for i, line := range strings.Split(src, "\n") {
		if kinds[i] == kindImport {
			if first < 0 {
				first = i
			}
			text.WriteString(line)
		}
		text.WriteByte('\n')
	}
	if first < 0 {
		return nil, 0, nil
	}
	f, err := parser.ParseFile(token.NewFileSet(), "", "package p;"+text.String(), parser.ImportsOnly)
	if err != nil {
		return nil, 0, fmt.Errorf("its imports don't parse: %v", err)
	}
	return f.Imports, first, nil
}

// thirdParty reports whether path is outside this module and the
// standard library, whose paths start with an element without a dot.
func thirdParty(path string) bool {
	return !strings.HasPrefix(path, modulePath) && strings.Contains(strings.Split(path, "/")[0], ".")
}

// packageName is the name an import path's package declares.
func (c *checker) packageName(path string) string {
	for name, p := range c.names {
		if p == path {
			return name
		}
	}
	return path[strings.LastIndex(path, "/")+1:]
}

var (
	selectorRe = regexp.MustCompile(`\b([a-z][a-z0-9]*)\.([A-Za-z_][A-Za-z0-9_]*)`)
	refRe      = regexp.MustCompile(`\b([a-z][a-z0-9]*)\.([A-Z][A-Za-z0-9_]*)(?:\.([A-Z][A-Za-z0-9_]*))?`)
	importedRe = regexp.MustCompile(`^(\S+) already declared through import of package`)
	ownTypeRe  = regexp.MustCompile(`\(type \*?([A-Za-z_][A-Za-z0-9_]*) has no field or method`)
)

// stripComments blanks out comments and string literals, keeping the
// line structure.
func stripComments(src string) string {
	b := []byte(src)
	fset := token.NewFileSet()
	file := fset.AddFile("", -1, len(b))
	var s scanner.Scanner
	s.Init(file, b, nil, scanner.ScanComments)
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.COMMENT || tok == token.STRING || tok == token.CHAR {
			off := file.Offset(pos)
			for i := off; i < off+len(lit) && i < len(b); i++ {
				if b[i] != '\n' {
					b[i] = ' '
				}
			}
		}
	}
	return string(b)
}

// typeCheck type-checks the wrapped block and returns the errors that
// aren't explained by its being a fragment.
func (c *checker) typeCheck(b block) ([]problem, error) {
	drop, given := map[string]bool{}, map[string]bool{}
	for attempt := 0; ; attempt++ {
		src, err := c.wrap(b, drop, given)
		if err != nil {
			return nil, err
		}
		f, syntax, err := c.parse(src)
		if f == nil {
			return syntax, err
		}
		pkg, errs := c.checkTypes(f)
		if attempt < 5 && settleNames(errs, drop, given) {
			continue
		}
		return append(c.typeProblems(pkg, errs), c.commentProblems(b, f)...), nil
	}
}

// parse parses a wrapped block. A block that isn't Go returns no file,
// and its first syntax error as a problem.
func (c *checker) parse(src string) (*ast.File, []problem, error) {
	// A name with no directory: a relative //line filename is taken
	// relative to the directory of the file it appears in.
	f, err := parser.ParseFile(c.fset, "snippet.go", src, parser.ParseComments|parser.SkipObjectResolution)
	if err == nil {
		return f, nil, nil
	}
	var list scanner.ErrorList
	if errors.As(err, &list) && len(list) > 0 {
		return nil, []problem{{list[0].Pos.Filename, list[0].Pos.Line, "doesn't parse as Go (" + list[0].Msg + "): fix it, or mark the block <!-- docs-snippets: partial: why -->"}}, nil
	}
	return nil, nil, err
}

// checkTypes type-checks f, returning its package and every error.
func (c *checker) checkTypes(f *ast.File) (*types.Package, []types.Error) {
	var errs []types.Error
	conf := types.Config{
		Importer: c.imp,
		Error: func(err error) {
			errs = append(errs, err.(types.Error))
		},
	}
	pkg, _ := conf.Check("snippet", c.fset, []*ast.File{f}, nil)
	return pkg, errs
}

// settleNames looks in errs for names the wrapper got wrong. For a
// package-level declaration named like a package the wrapper imported,
// it adds that import to drop; for a conventional name used without
// being declared, it adds the name to given. It reports whether it
// added any, and so whether to wrap and check the block again.
func settleNames(errs []types.Error, drop, given map[string]bool) bool {
	added := false
	for _, e := range errs {
		if m := importedRe.FindStringSubmatch(e.Msg); m != nil && !drop[m[1]] {
			drop[m[1]] = true
			added = true
		}
		name, undefined := strings.CutPrefix(e.Msg, "undefined: ")
		if _, conventional := conventions[name]; undefined && conventional && !given[name] {
			given[name] = true
			added = true
		}
	}
	return added
}

// typeProblems returns the errors in errs that aren't explained by the
// block, type-checked as pkg, being a fragment.
func (c *checker) typeProblems(pkg *types.Package, errs []types.Error) []problem {
	var ps []problem
	for _, e := range errs {
		if ignorable(e.Msg) || ownTypeMember(pkg, e.Msg) {
			continue
		}
		p := c.fset.Position(e.Pos)
		ps = append(ps, problem{p.Filename, p.Line, e.Msg})
	}
	return ps
}

// ownTypeMember reports whether a type error is about a field or method
// of a stand-in type the block declares (one it leaves the reader to
// write).
func ownTypeMember(pkg *types.Package, msg string) bool {
	m := ownTypeRe.FindStringSubmatch(msg)
	if m == nil || pkg == nil {
		return false
	}
	tn, ok := pkg.Scope().Lookup(m[1]).(*types.TypeName)
	return ok && tn.Pkg() == pkg
}

// commentProblems checks the references in the comments of f, the
// wrapped block, that are b's own.
func (c *checker) commentProblems(b block, f *ast.File) []problem {
	var ps []problem
	for _, cg := range f.Comments {
		for _, cm := range cg.List {
			// checkRefs counts lines from the comment's first, so each
			// reference reports its own line.
			if p := c.fset.Position(cm.Pos()); p.Filename == b.file {
				ps = append(ps, c.checkRefs(b, cm.Text, p.Line)...)
			}
		}
	}
	return ps
}

// ignorable reports whether a type error comes from the block being a
// fragment rather than from the API it uses.
func ignorable(msg string) bool {
	if rest, ok := strings.CutPrefix(msg, "undefined: "); ok {
		// A name the block uses without declaring it; "undefined:
		// pkg.Name" is a real error.
		return !strings.Contains(rest, ".")
	}
	for _, s := range []string{
		"and not used", // a variable, or an import
		"too many return values",
		"not enough return values",
		"missing return",
		"is not used",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// checkRefs checks every pkg.Name and pkg.Type.Member in text (which
// starts at Markdown line line) against the packages' export data.
func (c *checker) checkRefs(b block, text string, line int) []problem {
	var ps []problem
	for i, l := range strings.Split(text, "\n") {
		for _, m := range refRe.FindAllStringSubmatch(l, -1) {
			if msg := c.checkRef(m[1], m[2], m[3]); msg != "" {
				ps = append(ps, problem{b.file, line + i, msg})
			}
		}
	}
	return ps
}

// checkRef returns what's wrong with a reference to pkgName.name, or to
// its field or method member unless that's "". It returns "" if nothing
// is, or pkgName isn't a package the checker knows.
func (c *checker) checkRef(pkgName, name, member string) string {
	path, ok := c.names[pkgName]
	if !ok {
		return ""
	}
	pkg, err := c.imp.Import(path)
	if err != nil {
		return fmt.Sprintf("can't load %s: %v", path, err)
	}
	obj := pkg.Scope().Lookup(name)
	if obj == nil || !obj.Exported() {
		return fmt.Sprintf("%s.%s doesn't exist", pkgName, name)
	}
	tn, isType := obj.(*types.TypeName)
	if member == "" || !isType {
		return ""
	}
	if found, _, _ := types.LookupFieldOrMethod(tn.Type(), true, pkg, member); found == nil {
		return fmt.Sprintf("%s.%s has no field or method %s", pkgName, name, member)
	}
	return ""
}
