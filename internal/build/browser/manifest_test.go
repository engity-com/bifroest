package browser

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/engity-com/bifroest"
	"github.com/stretchr/testify/require"
)

func fixture(t *testing.T) (*Manifest, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/minimal.json")
	require.NoError(t, err)
	var fixture Manifest
	require.NoError(t, json.Unmarshal(raw, &fixture))
	fixture.Bun = bifroest.ToolVersion("bun")
	fixture.Go = "go" + bifroest.ToolVersion("go")
	for i := range fixture.Components {
		if fixture.Components[i].Ecosystem == "go-runtime" {
			fixture.Components[i].Version = bifroest.ToolVersion("go")
		}
	}
	raw, err = json.Marshal(fixture)
	require.NoError(t, err)
	m, err := Decode(raw)
	require.NoError(t, err)
	return m, raw
}

func TestDistributionVersionsRemainTruthfulAndIntegrityChecksStayEnabled(t *testing.T) {
	m, _ := fixture(t)
	m.Bun, m.Go = "1.5.0", "go1.26.9"
	for i := range m.Components {
		if m.Components[i].Ecosystem == "go-runtime" {
			m.Components[i].Version = "1.26.9"
		}
	}
	require.Error(t, m.Validate())
	t.Setenv("BIFROEST_SKIP_TOOL_VERSION_CHECKS", "1")
	require.NoError(t, m.Validate())
	m.Go = "go1.26.9 (distribution compiler build)"
	require.NoError(t, m.Validate(), "retain the complete distribution compiler identity")
	m.Assets[0].SHA256 = "tampered"
	require.Error(t, m.Validate())
	m.Assets[0].SHA256 = strings.Repeat("0", 64)
	m.Components = append(m.Components, Component{Ecosystem: "go-runtime", Name: "Go runtime and standard library",
		Version: "1.27.4", License: "BSD-3-Clause", LicenseTextSource: "wrong compiler", Artifacts: []string{"go-wasm-exec.js"}})
	require.Error(t, m.Validate(), "skip must not break compiler/runtime inventory pairing")
}

func TestPreparedUIHasNoCompilerRuntimeWasmOrGoLicenseMetadata(t *testing.T) {
	m, _ := fixture(t)
	m.Schema, m.Go = PreparedSchema, ""
	m.Assets = slices.DeleteFunc(m.Assets, func(file File) bool { return GoAsset(file.Name) })
	m.Assets = append(m.Assets, File{Name: "frontend-licenses.txt",
		SHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})
	require.NoError(t, m.Validate())
	for _, name := range []string{"browser-key.wasm", "browser-evidence.wasm.gz", "go-wasm-exec.js", "browser-key-components.json", "third-party-licenses.txt"} {
		clone := *m
		clone.Assets = append(slices.Clone(m.Assets), File{Name: name, SHA256: strings.Repeat("0", 64)})
		require.Error(t, clone.Validate(), name)
	}
}

func TestBrowserBuildManifestBoundsAndExactInventory(t *testing.T) {
	m, raw := fixture(t)
	root := fstest.MapFS{Filename: &fstest.MapFile{Data: raw}}
	for _, file := range m.Assets {
		root[file.Name] = &fstest.MapFile{Data: []byte{}}
	}
	require.NoError(t, m.VerifyAssets(root))
	root["extra.js"] = &fstest.MapFile{Data: []byte("unlisted")}
	require.Error(t, m.VerifyAssets(root))
	delete(root, "extra.js")
	root["index.html"].Data = []byte("tampered")
	require.Error(t, m.VerifyAssets(root))
	root["index.html"].Data = []byte{}
	delete(root, "browser-key-worker.js")
	require.Error(t, m.VerifyAssets(root))
	for _, malformed := range [][]byte{append(bytes.Clone(raw), []byte(`{}`)...), bytes.Replace(raw, []byte(`"bun":`), []byte(`"unknown":true,"bun":`), 1), bytes.Repeat([]byte("x"), MaximumManifestBytes+1)} {
		_, err := Decode(malformed)
		require.Error(t, err)
	}
}

func TestBrowserManifestRejectsUnsupportedAndAmbiguousComponents(t *testing.T) {
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.Assets = append(m.Assets, m.Assets[0]) },
		func(m *Manifest) { m.Inputs[0].Name = "../outside" },
		func(m *Manifest) { m.Assets[0].Bytes = 8<<20 + 1 },
		func(m *Manifest) { m.Components[0].Integrity = "sha512-invalid" },
		func(m *Manifest) { m.Components[0].License = "unknown" },
		func(m *Manifest) { m.Components = append(m.Components, m.Components[0]) },
		func(m *Manifest) { m.Components[0].Artifacts = []string{"outside.wasm"} },
		func(m *Manifest) { m.Scope = "signed provenance" },
		func(m *Manifest) { m.Bun = "99.0.0" },
		func(m *Manifest) { m.Go = "go99.0.0" },
		func(m *Manifest) { m.LocalBundlingPatches = nil },
	} {
		m, _ := fixture(t)
		change(m)
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		_, err = Decode(raw)
		require.Error(t, err)
	}
}

func TestBrowserManifestRejectsLegacyNodeRuntimeMetadata(t *testing.T) {
	_, raw := fixture(t)
	legacy := bytes.Replace(raw, []byte(`"bifroest-browser-build-v2"`), []byte(`"bifroest-browser-build-v1"`), 1)
	_, err := Decode(legacy)
	require.Error(t, err, "a Node-based build must not claim the Bun-only schema")
	withNode := bytes.Replace(raw, []byte(`"bun":`), []byte(`"node":"legacy-runtime","bun":`), 1)
	require.NotEqual(t, raw, withNode)
	_, err = Decode(withNode)
	require.Error(t, err, "the Bun-only manifest must not accept a pretend Node runtime")
}

func TestVendoredSvgKeepsStrictReviewedProvenanceAndExactSourceBinding(t *testing.T) {
	for _, mutate := range []func(*Manifest, *Component){
		nil,
		func(_ *Manifest, c *Component) { c.Source = "https://unreviewed.invalid/icon" },
		func(_ *Manifest, c *Component) { c.UpstreamPathSHA256 = "a" + c.UpstreamPathSHA256[1:] },
		func(_ *Manifest, c *Component) { c.Name = "Other icon" },
		func(_ *Manifest, c *Component) { c.Version = "invented-version" },
		func(_ *Manifest, c *Component) { c.Integrity = "sha256-invalid" },
		func(m *Manifest, _ *Component) { m.Inputs = m.Inputs[:len(m.Inputs)-1] },
		func(_ *Manifest, c *Component) { c.Ecosystem = "npm"; c.Version = "1.0.0" },
	} {
		m, _ := fixture(t)
		digest := bytes.Repeat([]byte{3}, 32)
		m.Inputs = append(m.Inputs, File{Name: "web/src/ui/LeftPanelCloseIcon.tsx", Bytes: 1024, SHA256: hex.EncodeToString(digest)})
		c := Component{Ecosystem: "vendored-svg", Name: "Google Material Symbols / left_panel_close", Version: "24px outlined", License: "Apache-2.0", Integrity: "sha256-" + base64.StdEncoding.EncodeToString(digest), LicenseTextSource: "vendored SVG", Artifacts: []string{"browser-ui"}, Source: "https://github.com/google/material-design-icons/tree/master/symbols/web/left_panel_close", UpstreamPathSHA256: "909577477a457f6902f6000398429358f32e11333146c050e80bb8abd9e4946f"}
		if mutate != nil {
			mutate(m, &c)
		}
		m.Components = append(m.Components, c)
		raw, err := json.Marshal(m)
		require.NoError(t, err)
		_, err = Decode(raw)
		if mutate == nil {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
	}
}
