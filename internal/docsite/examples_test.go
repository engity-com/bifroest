package docsite

import (
	"fmt"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
	"gopkg.in/yaml.v3"
)

func codeBlocks(document *html.Node, language string) []*html.Node {
	return descendants(document, func(n *html.Node) bool {
		return n.Data == "code" && attribute(n, "data-lang") == language
	})
}

func yamlExample(t *testing.T, code *html.Node) map[string]any {
	t.Helper()
	var result map[string]any
	if err := yaml.Unmarshal([]byte(nodeText(code)), &result); err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected a YAML configuration object")
	}
	return result
}

func object(t *testing.T, value any) map[string]any {
	t.Helper()
	result, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected a configuration object, got %T: %v", value, value)
	}
	return result
}

func objectAt(t *testing.T, value any, keys ...string) map[string]any {
	t.Helper()
	for _, key := range keys {
		value = object(t, value)[key]
	}
	return object(t, value)
}

func sectionNodes(t *testing.T, document *html.Node, id string) []*html.Node {
	t.Helper()
	heading := findID(document, id)
	if heading == nil {
		t.Fatalf("missing section %s", id)
	}
	start := heading
	if slices.Contains(strings.Fields(attribute(heading.Parent, "class")), "bifroest-reference-signature") {
		start = heading.Parent
	}
	var result []*html.Node
	for node := start.NextSibling; node != nil; node = node.NextSibling {
		candidate := node
		if slices.Contains(strings.Fields(attribute(node, "class")), "bifroest-reference-signature") {
			if headings := classNodes(node, "bifroest-reference-title"); len(headings) == 1 {
				candidate = headings[0]
			}
		}
		if candidate.Type == html.ElementNode && len(candidate.Data) == 2 && candidate.Data[0] == 'h' &&
			candidate.Data[1] >= '1' && candidate.Data[1] <= heading.Data[1] {
			break
		}
		result = append(result, node)
	}
	return result
}

func yamlSection(t *testing.T, document *html.Node, id string) []map[string]any {
	t.Helper()
	var result []map[string]any
	for _, node := range sectionNodes(t, document, id) {
		for _, code := range codeBlocks(node, "yaml") {
			result = append(result, yamlExample(t, code))
		}
	}
	return result
}

func checkConfigurationExamples(t *testing.T, directory, prefix string, snapshot *Snapshot) {
	t.Helper()
	browser := outputPage(t, directory, "guides/browser-access.md")
	browserExamples := codeBlocks(browser, "yaml")
	if len(browserExamples) == 0 {
		t.Fatal("browser guide has no configuration example")
	}
	config := yamlExample(t, browserExamples[0])
	http := objectAt(t, config, "http")
	tls := http["tls"]
	if tls == nil {
		tls = "" // An omitted selector uses tls.default.
	}
	if name, ok := tls.(string); ok {
		if name == "" {
			name = "default"
		}
		tls = objectAt(t, config, "tls")[name]
	}
	if objectAt(t, tls, "acme")["acceptTerms"] != true ||
		!reflect.DeepEqual(http["addresses"], []any{":443"}) {
		t.Fatal("browser guide lost HTTPS/ACME setup")
	}
	tlsPage := outputPage(t, directory, "reference/transports/tls/index.md")
	inline := yamlSection(t, tlsPage, "inline-tls")[0]
	named := yamlSection(t, tlsPage, "referenced-tls")[0]
	if !reflect.DeepEqual(objectAt(t, inline, "http", "tls"), objectAt(t, named, "tls")[objectAt(t, named, "http")["tls"].(string)]) {
		t.Fatal("inline and named TLS examples no longer use equivalent definitions")
	}
	tunnelPage := outputPage(t, directory, "reference/connection/http/index.md")
	tunnels := yamlSection(t, tunnelPage, "ssh-tunnels-only")
	if len(tunnels) != 1 || objectAt(t, tunnels[0], "ssh")["enabled"] != false ||
		objectAt(t, tunnels[0], "http", "webUi")["enabled"] != false ||
		objectAt(t, tunnels[0], "http", "loginFlow")["enabled"] != false ||
		objectAt(t, tunnels[0], "http", "tls", "acme")["acceptTerms"] != true {
		t.Fatal("SSH tunnel example acquired browser/login endpoints or lost TLS")
	}
	flowPage := outputPage(t, directory, "reference/flow.md")
	flowExamples := yamlSection(t, flowPage, "property-authorization")
	if len(flowExamples) != 2 {
		t.Fatalf("expected two inline/named flow examples, got %d", len(flowExamples))
	}
	first := object(t, flowExamples[0]["flows"].([]any)[0])
	second := object(t, flowExamples[1]["flows"].([]any)[0])
	second["authorization"] = objectAt(t, flowExamples[1], "authorizations")[second["authorization"].(string)]
	second["environment"] = objectAt(t, flowExamples[1], "environments")[second["environment"].(string)]
	if !reflect.DeepEqual(first, second) {
		t.Fatal("inline and referenced flow examples disagree")
	}
	for _, kind := range []string{"local", "simple", "htpasswd"} {
		document := outputPage(t, directory, "reference/authorization/"+kind+".md")
		found := false
		for _, code := range codeBlocks(document, "yaml") {
			var example map[string]any
			if err := yaml.Unmarshal([]byte(nodeText(code)), &example); err != nil {
				continue // This page also documents intentionally partial YAML.
			}
			if example["type"] != kind || example["remoteName"] == nil {
				continue
			}
			template, ok := example["remoteName"].(string)
			if !ok || !strings.Contains(template, `regexReplaceAll "@[^@]+$" .remote.user ""`) {
				continue
			}
			template = strings.TrimSpace(template)
			if !strings.HasPrefix(template, `{{- if eq .connection.transport "ssh" -}}`) ||
				!strings.HasSuffix(template, "{{- end -}}") {
				t.Fatalf("%s: name mapping is no longer a complete transport-aware template", kind)
			}
			found = true
		}
		if !found {
			t.Fatalf("%s: authorization-owned SSH suffix example missing", kind)
		}
	}
	for source, next := range map[string]string{
		"guides/saml/google-saml-ssh.md":   "saml/#access-and-logout",
		"guides/saml/entra-id-saml-ssh.md": "saml/#access-and-logout",
		"guides/oidc/keycloak-oidc-ssh.md": "oidc/authorization-code/#refresh-token",
		"guides/oidc/entra-id-oidc-ssh.md": "oidc/authorization-code/#refresh-token",
	} {
		document := outputPage(t, directory, source)
		steps := sectionNodes(t, document, "next-steps")
		var links []string
		for _, node := range steps {
			links = append(links, linksIn(node)...)
		}
		for _, expected := range []string{
			prefix + "reference/environment/", prefix + "reference/transports/tls/",
			prefix + "reference/authorization/" + next,
		} {
			if !slices.Contains(links, expected) {
				t.Fatalf("%s: SSO next steps lost %s", source, expected)
			}
		}
		if findID(document, "troubleshooting") == nil || findID(document, "ssh-login") == nil || findID(document, "browser-login") == nil {
			t.Fatalf("%s: login/troubleshooting structure lost", source)
		}
	}
	checked := 0
	for _, page := range snapshot.Pages {
		if strings.HasSuffix(page.URL, ".html") {
			continue
		}
		document := outputPage(t, directory, strings.TrimPrefix(page.URL, "/")+"index.md")
		// Prefer the snapshot URL for leaf pages; outputPage maps /x/index.md
		// to the same /x/ artifact independently of source bundle layout.
		for _, code := range codeBlocks(document, "yaml") {
			var example any
			if err := yaml.Unmarshal([]byte(nodeText(code)), &example); err != nil {
				continue // Fragment/placeholder examples are intentionally not configs.
			}
			checkRememberMeExample(t, example, path.Dir(strings.Trim(page.URL, "/")) == "reference/authorization", page.URL, nil)
			checked++
		}
	}
	if checked < 50 {
		t.Fatalf("YAML example coverage unexpectedly empty: %d", checked)
	}
	t.Logf("Checked %d rendered YAML examples for supported RememberMe authorization settings.", checked)
}

func checkRememberMeExample(t *testing.T, value any, authorizationPage bool, source string, keys []string) {
	t.Helper()
	switch node := value.(type) {
	case map[string]any:
		isAuthorization := len(keys) == 0 && authorizationPage && node["type"] != nil ||
			len(keys) > 0 && keys[len(keys)-1] == "authorization" ||
			len(keys) > 1 && keys[len(keys)-2] == "authorizations"
		if setting, exists := node["rememberMe"]; isAuthorization && exists {
			if node["type"] == "none" || node["type"] == "bifroest" || setting != "allowedAndEnabledByDefault" {
				t.Fatalf("%s %v: unsupported RememberMe example: %v", source, keys, node)
			}
		}
		for key, child := range node {
			checkRememberMeExample(t, child, authorizationPage, source, append(slices.Clone(keys), key))
		}
	case []any:
		for index, child := range node {
			checkRememberMeExample(t, child, authorizationPage, source, append(slices.Clone(keys), fmt.Sprint(index)))
		}
	}
}
