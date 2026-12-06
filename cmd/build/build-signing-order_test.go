package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// These guards verify orchestration structure. Command-fixture tests cover
// signing/notarization failures; real Apple trust checks still require macOS.
func TestNativeSigningIsOrchestratedBeforeMetadataInstallersAndArchives(t *testing.T) {
	calls := buildMethodCalls(t, "build.go", "build", "buildSingle")
	requireBuildCallOrder(t, calls,
		"this.binary.compile",
		"this.binary.prepareDarwinBinary",
		"this.binary.signWindowsFile",
		"this.binary.save",
		"this.msi.create",
		"this.pkg.create",
		"this.archive.create",
	)
	compile := buildMethodCalls(t, "build-binary.go", "buildBinary", "compile")
	require.NotContains(t, compile, "this.prepareDarwinBinary", "the compiler must not own a separate Darwin signing path")
	require.NotContains(t, compile, "this.signWindowsFile")
}

func TestBothNativeInstallersAreBuiltBeforeTheirOuterSignature(t *testing.T) {
	requireBuildCallOrder(t, buildMethodCalls(t, "build-msi.go", "buildMSI", "create"),
		"windowspackage.Compile", "this.binary.signWindowsFile")
	requireBuildCallOrder(t, buildMethodCalls(t, "build-pkg.go", "buildPKG", "create"),
		"validateDarwinSignature", "stagePKGPayload", "macpackage.Compile", "this.sign")
	requireBuildCallOrder(t, buildMethodCalls(t, "build-binary-darwin.go", "buildBinary", "prepareDarwinBinary"),
		"this.signDarwin", "validateDarwinSignature", "this.notarizeDarwin")
}

func TestNativePackagesFinishBeforeSBOMsChecksumsAndPublication(t *testing.T) {
	requireBuildCallOrder(t, buildMethodCalls(t, "build.go", "build", "buildAll"),
		"this.buildSingle", "this.archive.createAll", "this.sbom.create",
		"this.releaseManifest.create", "this.digest.create", "this.publish")
}

func requireBuildCallOrder(t *testing.T, calls []string, expected ...string) {
	t.Helper()
	previous := -1
	for _, name := range expected {
		index := slices.Index(calls, name)
		require.NotEqual(t, -1, index, "missing call %s", name)
		require.Greater(t, index, previous, "%s must follow the preceding build phase", name)
		previous = index
	}
}

func buildMethodCalls(t *testing.T, filename, receiver, method string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filename, nil, 0)
	require.NoError(t, err)
	var expressionName func(ast.Expr) string
	expressionName = func(expression ast.Expr) string {
		switch v := expression.(type) {
		case *ast.Ident:
			return v.Name
		case *ast.SelectorExpr:
			return expressionName(v.X) + "." + v.Sel.Name
		case *ast.StarExpr:
			return expressionName(v.X)
		default:
			return ""
		}
	}
	for _, declaration := range file.Decls {
		function, ok := declaration.(*ast.FuncDecl)
		if !ok || function.Name.Name != method || function.Recv == nil ||
			expressionName(function.Recv.List[0].Type) != receiver {
			continue
		}
		var calls []string
		ast.Inspect(function.Body, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				calls = append(calls, expressionName(call.Fun))
			}
			return true
		})
		return calls
	}
	t.Fatalf("method %s.%s not found in %s", receiver, method, filename)
	return nil
}
