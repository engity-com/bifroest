package docsite

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func checkTestingContracts(t *testing.T, root, directory, prefix string) {
	t.Helper()
	suites := outputPage(t, directory, "reference/testing/suites.md")
	var documented []string
	for _, heading := range classNodes(suites, "bifroest-reference-title") {
		if name, ok := strings.CutPrefix(attribute(heading, "id"), "property-"); ok {
			documented = append(documented, name)
		}
	}
	expected := suiteRegistrationKeys(t, root)
	slices.Sort(documented)
	slices.Sort(expected)
	if !slices.Equal(documented, expected) {
		t.Fatalf("suite properties differ from runtime registration: got %v, want %v", documented, expected)
	}
	functions := outputPage(t, directory, "reference/testing/lua.md")
	for _, name := range []string{"suite", "object", "list", "file-content"} {
		var arguments, returns, example bool
		for _, node := range sectionNodes(t, functions, "function-"+name) {
			if node.Data == "h3" {
				text := strings.TrimSpace(nodeText(node))
				arguments = arguments || strings.HasPrefix(text, "Arguments")
				returns = returns || strings.HasPrefix(text, "Return value")
				example = example || strings.HasPrefix(text, "Example")
			}
			if name == "suite" {
				example = example || slices.Contains(linksIn(node), prefix+"reference/testing/suites/#suite")
			}
		}
		if !arguments || !returns || !example {
			t.Fatalf("%s: function lost its argument, return-value or example section", name)
		}
	}
	assertions := outputPage(t, directory, "reference/testing/assertions.md")
	for _, id := range []string{"arguments", "return-value", "errors", "example"} {
		if heading := findID(assertions, id); heading == nil || heading.Data != "h3" {
			t.Fatalf("assertions: missing function section %s", id)
		}
	}
	cli := outputPage(t, directory, "reference/cli/test.md")
	for _, id := range []string{"syntax", "arguments", "test-flags", "output", "examples", "availability"} {
		if heading := findID(cli, id); heading == nil || heading.Data != "h2" {
			t.Fatalf("test CLI: missing command section %s", id)
		}
	}
	if len(codeBlocks(cli, "lua")) != 0 {
		t.Fatal("test CLI reference duplicates the Lua walkthrough")
	}
	for _, link := range []string{"guides/testing/", "reference/testing/"} {
		if !slices.Contains(linksIn(cli), prefix+link) {
			t.Fatalf("test CLI reference detached from %s", link)
		}
	}

	// These examples already have executable contracts in
	// pkg/test/documentation_test.go. Compare rendered copy text without
	// importing product providers into the lightweight docs tools. Only the
	// renderer-owned final line break is ignored; indentation stays significant.
	pages, err := filepath.Glob(filepath.Join(root, "docs/reference/testing/*.md"))
	if err != nil {
		t.Fatal(err)
	}
	pages = append(pages, filepath.Join(root, "docs/guides/testing.md"))
	fence := regexp.MustCompile("(?ms)^```(lua|yaml|shell|text)[^\\n]*\\n(.*?)^```[ \\t]*$")
	checked := 0
	for _, file := range pages {
		source, err := filepath.Rel(filepath.Join(root, "docs"), file)
		if err != nil {
			t.Fatal(err)
		}
		source = filepath.ToSlash(source)
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		original := string(raw)
		// Native Windows checkouts may use CRLF; clipboard contracts use LF.
		original = strings.ReplaceAll(original, "\r\n", "\n")
		document := outputPage(t, directory, source)
		for _, language := range []string{"lua", "yaml", "shell", "text"} {
			var expected []string
			for _, match := range fence.FindAllStringSubmatch(original, -1) {
				if match[1] == language {
					expected = append(expected, strings.TrimSuffix(match[2], "\n"))
				}
			}
			var actual []string
			for _, code := range codeBlocks(document, language) {
				actual = append(actual, strings.TrimSuffix(nodeText(code), "\n"))
			}
			if !slices.Equal(actual, expected) {
				t.Fatalf("%s: rendered %s examples differ from the original tested examples:\ngot %q\nwant %q", source, language, actual, expected)
			}
			checked += len(actual)
		}
		content := classNodes(document, "td-content")
		if len(content) != 1 {
			t.Fatalf("%s: testing content missing", source)
		}
		text := strings.ToLower(nodeText(content[0]))
		for _, private := range []string{
			"finalizeAuth", "ProjectLocalUnixTarget", "ProjectLocalWindowsTarget",
			"BindAssumedOidcAuthentication", "facade entry", "nil-valued getters",
			"experimental", "test/policy/", "test/policy-oidc", "test/policy-http",
		} {
			if strings.Contains(text, strings.ToLower(private)) {
				t.Fatalf("%s: operator reference exposes obsolete/private implementation detail %q", source, private)
			}
		}
		for _, code := range codeBlocks(document, "lua") {
			if strings.Contains(nodeText(code), "apiVersion") {
				t.Fatalf("%s: report apiVersion leaked into suite declarations", source)
			}
		}
	}
	if checked < 25 {
		t.Fatalf("too few testing examples checked: %d", checked)
	}
	t.Logf("Checked %d rendered testing examples against the original Lua/YAML/command/report text.", checked)
}

func suiteRegistrationKeys(t *testing.T, root string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, "pkg/test/lua.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var result []string
	calls := 0
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Name.Name != "register" || function.Recv == nil {
			continue
		}
		ast.Inspect(function.Body, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			method, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || method.Sel.Name != "checkKeys" {
				return true
			}
			table, ok := call.Args[0].(*ast.Ident)
			if !ok || table.Name != "table" {
				return true
			}
			calls++
			for _, argument := range call.Args[1:] {
				literal, ok := argument.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					t.Fatal("runtime registration keys are no longer string literals; review the AST contract")
				}
				name, err := strconv.Unquote(literal.Value)
				if err != nil {
					t.Fatal(err)
				}
				result = append(result, name)
			}
			return false
		})
	}
	if calls != 1 || len(result) == 0 {
		t.Fatal("could not identify the suite registration allowlist")
	}
	return result
}
