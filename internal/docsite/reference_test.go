package docsite

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func referenceDescription(t *testing.T, document *html.Node, id string, level int) *html.Node {
	t.Helper()
	heading := findID(document, id)
	if heading == nil || heading.Data != "h"+strconv.Itoa(level) {
		t.Fatalf("%s: missing/wrong-level reference heading", id)
	}
	if !slices.Contains(strings.Fields(attribute(heading.Parent, "class")), "bifroest-reference-signature") {
		t.Fatalf("%s: heading and metadata must share the same responsive signature", id)
	}
	for node := heading.NextSibling; node != nil; node = node.NextSibling {
		if node.Type == html.ElementNode {
			if node.Data != "p" {
				t.Fatalf("%s: expected a typed description, got %s", id, node.Data)
			}
			return node
		}
	}
	t.Fatalf("%s: typed description missing", id)
	return nil
}

const sshBannerDefault = "\"{{ `/etc/ssh/sshd-banner` | file `optional` | default `Transcend with Engity's Bifröst\\n\\n` }}\""

func checkTypedReferences(t *testing.T, root, directory, prefix string) {
	t.Helper()
	for _, spec := range []struct {
		source, id, label, ref, defaultJSON string
		level                               int
		required, optional                  bool
	}{
		{"reference/authorization/saml.md", "property-idp", "IdP or XML", "#idp", "", 3, false, false},
		{"reference/authorization/saml.md", "idp-property-entityId", "string", "", "", 4, true, false},
		{"reference/authorization/saml.md", "idp-property-ssoUrl", "string", "", "", 4, true, false},
		{"reference/authorization/saml.md", "idp-property-signingCertificates", "Array", "", "", 4, true, false},
		{"reference/authorization/saml.md", "idp-property-wantAuthnRequestsSigned", "bool", "", "false", 4, false, false},
		{"reference/authorization/saml.md", "subject-property-attribute", "string", "", `""`, 4, false, false},
		{"reference/authorization/saml.md", "subject-property-nameFormat", "string", "", `""`, 4, false, false},
		{"reference/authorization/saml.md", "attributes-property-groups", "string", "", `""`, 4, false, false},
		{"reference/authorization/saml.md", "attributes-property-groupsNameFormat", "string", "", `""`, 4, false, false},
		{"reference/authorization/saml.md", "property-maxAuthenticationAge", "Duration", prefix + "reference/data-type/#duration", "", 3, true, false},
		{"reference/authorization/saml.md", "property-loginTimeout", "Duration", prefix + "reference/data-type/#duration", `"2m"`, 3, false, false},
		{"reference/transports/tls/index.md", "acme-property-acceptTerms", "bool", "", "false", 3, false, false},
		{"reference/transports/tls/index.md", "acme-property-email", "string", "", `""`, 3, false, false},
		{"reference/transports/tls/index.md", "acme-property-directoryUrl", "URL", prefix + "reference/data-type/#url", `"https://acme-v02.api.letsencrypt.org/directory"`, 3, false, false},
		{"reference/transports/tls/index.md", "certificate-property-certificateFile", "File Path", "", "", 3, true, false},
		{"reference/transports/tls/index.md", "certificate-property-privateKeyFile", "File Path", "", "", 3, true, false},
		{"reference/transports/tls/index.md", "property-minVersion", "string", "", `"1.3"`, 3, false, false},
		{"reference/connection/http/index.md", "property-enabled", "bool or string", "", "false", 3, false, false},
		{"reference/connection/http/index.md", "property-tls", "TLS or name", prefix + "reference/transports/tls/", "", 3, false, false},
		{"reference/connection/ssh.md", "property-proxyProtocol", "bool", "", "false", 3, false, false},
		{"reference/connection/ssh.md", "property-banner", "string", prefix + "reference/context/connection/", sshBannerDefault, 3, false, false},
		{"reference/connection/ssh.md", "preparationMessages-property-end", "string", prefix + "reference/context/preparation-process/", `"\r{{.title}}... DONE!\n"`, 4, false, false},
		{"reference/monitoring.md", "property-tls", "TLS or name", prefix + "reference/transports/tls/", "", 3, false, false},
		{"reference/monitoring.md", "property-allowedRemoteHosts", "IP Address or Network", prefix + "reference/data-type/#ip-address-or-network", "[]", 3, false, false},
		{"reference/testing/suites.md", "property-configuration", "string", "", "", 3, false, true},
	} {
		document := outputPage(t, directory, spec.source)
		description := referenceDescription(t, document, spec.id, spec.level)
		text := strings.Join(strings.Fields(nodeText(description)), " ")
		// Array types are displayed as []T, not as the word "Array".
		label := spec.label
		if label == "Array" {
			label = "[]"
		}
		if !strings.Contains(text, label) {
			t.Fatalf("%s#%s: type %q missing from %q", spec.source, spec.id, label, text)
		}
		if spec.ref != "" && !slices.Contains(linksIn(description), spec.ref) {
			t.Fatalf("%s#%s: wrong shared type reference", spec.source, spec.id)
		}
		if strings.Contains(text, "Required") != spec.required || strings.Contains(text, "Optional") != spec.optional {
			t.Fatalf("%s#%s: required/optional semantics changed: %s", spec.source, spec.id, text)
		}
		if spec.defaultJSON != "" {
			values := textElements(t, nodeHTML(t, description), "code")
			if !slices.Contains(values, spec.defaultJSON) {
				// Long defaults use a native JSON code block immediately after
				// the signature row.
				var next *html.Node
				for next = description.Parent.NextSibling; next != nil && next.Type != html.ElementNode; next = next.NextSibling {
				}
				if next == nil || !slices.ContainsFunc(textElements(t, nodeHTML(t, next), "code"), func(s string) bool {
					return strings.TrimSpace(s) == spec.defaultJSON
				}) {
					t.Fatalf("%s#%s: default value %s missing", spec.source, spec.id, spec.defaultJSON)
				}
			}
		} else if strings.Contains(text, " = ") {
			t.Fatalf("%s#%s: fabricated default", spec.source, spec.id)
		}
		toc := findID(document, "TableOfContents")
		if toc == nil || !slices.Contains(linksIn(toc), "#"+spec.id) {
			t.Fatalf("%s#%s: property missing from native outline", spec.source, spec.id)
		}
	}
	ssh := outputPage(t, directory, "reference/connection/ssh.md")
	banner := referenceDescription(t, ssh, "property-banner", 3)
	icons := descendants(banner, func(n *html.Node) bool { return attribute(n, "data-hint-type") == "templated" })
	if len(icons) != 1 || attribute(icons[0], "aria-label") != "Templated with Connection" ||
		attribute(icons[0].Parent, "href") != prefix+"reference/templating/" || !strings.Contains(nodeText(banner), " = ↵") {
		t.Fatal("SSH banner lost its template-context icon, link or long default indicator")
	}
	for _, kind := range []string{"local", "simple", "htpasswd", "oidc/authorization-code", "oidc/device-authorization"} {
		document := outputPage(t, directory, "reference/authorization/"+kind+".md")
		description := referenceDescription(t, document, "property-rememberMe", 3)
		if !slices.Contains(linksIn(description), prefix+"reference/data-type/#rememberme") {
			t.Fatalf("%s: RememberMe is no longer a shared value type", kind)
		}
	}
	flow := outputPage(t, directory, "reference/flow.md")
	keepAlive := referenceDescription(t, flow, "http-property-keepAlive", 4)
	for _, ref := range []string{"enforceable", "duration"} {
		if !slices.Contains(linksIn(keepAlive), prefix+"reference/data-type/#"+ref) {
			t.Fatal("keepAlive lost its composed Enforceable<Duration> type")
		}
	}
	checkTestingRuntimeFields(t, root, directory)
	checkTestingTypeLinks(t, directory, prefix)
}

func structJSONFields(t *testing.T, root, filename, name string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, filepath.FromSlash(filename)), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var result []string
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.TypeSpec)
		if !ok || spec.Name.Name != name {
			return true
		}
		fields, ok := spec.Type.(*ast.StructType)
		if !ok {
			t.Fatalf("%s is not a struct", name)
		}
		found = true
		for _, field := range fields.Fields.List {
			if field.Tag == nil {
				continue
			}
			raw, err := strconv.Unquote(field.Tag.Value)
			if err != nil {
				t.Fatal(err)
			}
			key, _, _ := strings.Cut(reflect.StructTag(raw).Get("json"), ",")
			if key != "" && key != "-" {
				result = append(result, key)
			}
		}
		return false
	})
	if !found || len(result) == 0 {
		t.Fatalf("%s: no tagged runtime fields found", name)
	}
	return result
}

func checkTestingRuntimeFields(t *testing.T, root, directory string) {
	t.Helper()
	expected := map[string][]string{}
	for _, spec := range []struct{ file, name, page, prefix string }{
		{"pkg/test/model.go", "input", "input", ""},
		{"pkg/test/model.go", "assumption", "input", "authentication-"},
		{"pkg/test/model.go", "requestInput", "requests", ""},
		{"pkg/test/model.go", "facts", "local", ""},
		{"pkg/test/model.go", "account", "local", "account-"},
		{"pkg/test/model.go", "accountGroup", "local", "group-"},
		{"pkg/test/model.go", "localGroup", "local", "local-group-"},
		{"pkg/authorization/assumed-oidc.go", "AssumedOidcFacts", "oidc", ""},
		{"pkg/authorization/assumed-oidc.go", "assumedOidcToken", "oidc", "token-"},
		{"pkg/authorization/assumed-oidc.go", "assumedOidcIDToken", "oidc", "id-token-"},
		{"pkg/authorization/assumed-oidc.go", "assumedOidcUserInfo", "oidc", "user-info-"},
	} {
		for _, field := range structJSONFields(t, root, spec.file, spec.name) {
			expected[spec.page] = append(expected[spec.page], spec.prefix+"property-"+field)
		}
	}
	for page, ids := range expected {
		document := outputPage(t, directory, "reference/testing/"+page+".md")
		var actual []string
		for _, heading := range classNodes(document, "bifroest-reference-title") {
			actual = append(actual, attribute(heading, "id"))
		}
		slices.Sort(actual)
		slices.Sort(ids)
		if !slices.Equal(actual, ids) {
			t.Fatalf("%s: documented properties differ from runtime JSON fields:\ngot %v\nwant %v", page, actual, ids)
		}
	}
	for page, parents := range map[string]map[string]string{
		"suites":   {"platform-": "platform"},
		"tests":    {},
		"input":    {"authentication-": "authentication"},
		"requests": {},
		"context":  {"flow-": "flow"},
		"local":    {"account-": "account", "group-": "group", "local-group-": "local-group"},
		"oidc":     {"token-": "token", "id-token-": "id-token", "user-info-": "user-info"},
	} {
		document := outputPage(t, directory, "reference/testing/"+page+".md")
		contents := classNodes(document, "td-content")
		if len(contents) != 1 {
			t.Fatal("testing reference content missing")
		}
		var stack []*html.Node
		for _, heading := range descendants(contents[0], func(n *html.Node) bool {
			return len(n.Data) == 2 && n.Data[0] == 'h' && n.Data[1] >= '1' && n.Data[1] <= '6'
		}) {
			for len(stack) > 0 && stack[len(stack)-1].Data >= heading.Data {
				stack = stack[:len(stack)-1]
			}
			if slices.Contains(strings.Fields(attribute(heading, "class")), "bifroest-reference-title") {
				id := attribute(heading, "id")
				parent := "properties"
				// Match the complete prefix before property-, not a substring.
				for prefix, name := range parents {
					if strings.HasPrefix(id, prefix+"property-") {
						parent = name
					}
				}
				if page == "context" && id == "property-flows" {
					parent = "configuration"
				}
				if len(stack) == 0 || attribute(stack[len(stack)-1], "id") != parent ||
					stack[len(stack)-1].Data[1]+1 != heading.Data[1] {
					t.Fatalf("%s#%s: property detached from its type section %s", page, id, parent)
				}
			}
			stack = append(stack, heading)
		}
	}
}

func checkTestingTypeLinks(t *testing.T, directory, prefix string) {
	t.Helper()
	for _, spec := range []struct{ page, id, target string }{
		{"suites", "property-name", "name"}, {"suites", "platform-property-os", "os-selector"},
		{"suites", "platform-property-arch", "architecture-selector"}, {"suites", "platform-property-version", "version-selector"},
		{"tests", "property-name", "name"}, {"input", "authentication-property-outcome", "authentication-outcome"},
		{"input", "authentication-property-mode", "authentication-mode"},
		{"requests", "property-requestingName", "requesting-name"}, {"requests", "property-transport", "transport"},
		{"requests", "property-method", "authentication-method"}, {"requests", "property-host", "server-authority"},
		{"requests", "property-slug", "slug"}, {"oidc", "token-property-expiry", "utc-timestamp"},
		{"oidc", "id-token-property-expiry", "utc-timestamp"}, {"oidc", "id-token-property-issuedAt", "utc-timestamp"},
		{"local", "account-property-uid", "unix-id"}, {"local", "group-property-gid", "unix-id"},
		{"local", "local-group-property-members", "sid"}, {"result", "property-decision", "decision"},
		{"result", "authentication-property-mode", "authentication-mode"}, {"result", "request-property-transport", "transport"},
		{"result", "request-property-method", "authentication-method"}, {"result", "request-property-requestingName", "requesting-name"},
		{"result", "request-property-slug", "slug"},
	} {
		document := outputPage(t, directory, "reference/testing/"+spec.page+".md")
		heading := findID(document, spec.id)
		if heading == nil {
			t.Fatalf("%s#%s: missing typed field", spec.page, spec.id)
		}
		level := int(heading.Data[1] - '0')
		description := referenceDescription(t, document, spec.id, level)
		if !slices.Contains(linksIn(description), prefix+"reference/testing/data-types/#"+spec.target) {
			t.Fatalf("%s#%s: shared value type link missing", spec.page, spec.id)
		}
	}
}
