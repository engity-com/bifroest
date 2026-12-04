// SPDX-License-Identifier: Apache-2.0

package macos

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type installerChoice struct {
	ID            string `xml:"id,attr"`
	Selected      string `xml:"selected,attr"`
	Enabled       string `xml:"enabled,attr"`
	StartSelected string `xml:"start_selected,attr"`
	Package       struct {
		ID string `xml:"id,attr"`
	} `xml:"pkg-ref"`
}

type installerComponent struct {
	ID     string `xml:"id,attr"`
	Active string `xml:"active,attr"`
	File   string `xml:",chardata"`
}

func TestInstallerRemovalIsExplicitAndEveryPackageIsGatedByTheOperation(t *testing.T) {
	raw, err := os.ReadFile("../../../contrib/packages/macos/Distribution.xml")
	require.NoError(t, err)
	var distribution struct {
		Choices    []installerChoice    `xml:"choice"`
		Components []installerComponent `xml:"pkg-ref"`
	}
	require.NoError(t, xml.Unmarshal(raw, &distribution))
	require.Len(t, distribution.Choices, 4)
	require.Len(t, distribution.Components, 4)
	choices := map[string]installerChoice{}
	for _, choice := range distribution.Choices {
		choices[choice.ID] = choice
	}
	require.Equal(t, "false", choices["uninstall"].StartSelected, "removal must never be the default")
	require.Equal(t, "!choices['uninstall'].selected", choices["core"].Selected)
	require.Equal(t, "!choices['uninstall'].selected", choices["service"].Enabled)
	require.Equal(t, "!choices['uninstall'].selected && choices['service'].selected", choices["start"].Enabled)
	for _, component := range distribution.Components {
		name := strings.TrimSpace(component.File)
		switch name {
		case "core.pkg":
			require.Equal(t, "!choices['uninstall'].selected", component.Active)
		case "service.pkg":
			require.Equal(t, "!choices['uninstall'].selected && choices['service'].selected", component.Active)
		case "start.pkg":
			require.Equal(t, "!choices['uninstall'].selected && choices['service'].selected && choices['start'].selected", component.Active)
		case "remove.pkg":
			require.Equal(t, "choices['uninstall'].selected", component.Active)
		default:
			t.Fatalf("unexpected component %q", name)
		}
	}
}

func TestInstallerChoiceExpressionsNeverCombineRemovalWithInstallation(t *testing.T) {
	bun, err := exec.LookPath("bun")
	if err != nil {
		t.Skip("Bun is required to evaluate Apple's actual Distribution choice expressions")
	}
	raw, err := os.ReadFile("../../../contrib/packages/macos/Distribution.xml")
	require.NoError(t, err)
	var distribution struct {
		Choices    []installerChoice    `xml:"choice"`
		Components []installerComponent `xml:"pkg-ref"`
	}
	require.NoError(t, xml.Unmarshal(raw, &distribution))
	input, err := json.Marshal(distribution)
	require.NoError(t, err)
	// Execute the expressions from the real XML, including hostile/stale
	// unattended selections with all installation checkboxes still selected.
	script := `
const d = await Bun.stdin.json();
const evaluate = (expression, choices) => expression === "" || !!Function("choices", "return (" + expression + ")")(choices);
const effective = choices => d.Components.filter(p =>
  choices[d.Choices.find(c => c.Package.ID === p.ID).ID].selected &&
  evaluate(p.Active, choices)).map(p => p.File.trim()).sort();
for (let mask = 0; mask < 16; mask++) {
  const choices = Object.fromEntries(["core", "service", "start", "uninstall"].map((id, i) => [id, { selected: !!(mask & (1 << i)) }]));
  const selected = effective(choices);
  if (choices.uninstall.selected) {
    if (JSON.stringify(selected) !== '["remove.pkg"]') throw Error("removal mixed with installation: " + JSON.stringify({mask, selected}));
    for (const id of ["core", "service", "start"]) {
      const c = d.Choices.find(c => c.ID === id);
      if (id === "core" ? evaluate(c.Selected, choices) : evaluate(c.Enabled, choices)) throw Error("installation UI remains active: " + id);
    }
  } else if (selected.includes("remove.pkg")) throw Error("removal without explicit opt-in");
  if (selected.includes("start.pkg") && !selected.includes("service.pkg")) throw Error("start without service");
}
const defaults = Object.fromEntries(d.Choices.map(c => [c.ID, { selected: c.StartSelected !== "false" }]));
if (JSON.stringify(effective(defaults)) !== '["core.pkg"]') throw Error("default must remain program-only installation");
console.log("16 real XML choice combinations and the default selection passed");
`
	command := exec.CommandContext(t.Context(), bun, "--eval", script)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
	require.Contains(t, string(output), "16 real XML choice combinations")
}

func TestScriptOnlyRemovalUsesTheInstalledUninstallerRatherThanInstallingPayload(t *testing.T) {
	raw, err := os.ReadFile("../../../contrib/packages/macos/remove/postinstall")
	require.NoError(t, err)
	script := string(raw)
	for _, expected := range []string{
		`root=${2%/}`, `uid=$(/usr/bin/id -u)`,
		`[ "$root" = "" ] && [ "${3%/}" = "" ]`,
		`[ ! -L "$path" ]`, `[ "$owner" = "$uid" ]`,
		`"$((0$mode & 0022))"`, `*+)`,
		`for name in bifroest uninstall package-files.json`,
		`exec "$directory/uninstall"`,
	} {
		require.Contains(t, script, expected)
	}
	for _, forbidden := range []string{"rm -rf", "pkgutil --forget", "service remove", "sudo", "eval", "curl", "wget"} {
		require.NotContains(t, script, forbidden)
	}
	require.NoFileExists(t, filepath.Join("../../../contrib/packages/macos/remove", "preinstall"))
}

func testNativeRemovalChoiceWithoutInstalling(t *testing.T, pkg string) {
	t.Helper()
	changes := filepath.Join(t.TempDir(), "choices.xml")
	require.NoError(t, os.WriteFile(changes, []byte(`<?xml version="1.0"?>
<plist version="1.0"><array>
<dict><key>choiceIdentifier</key><string>service</string><key>choiceAttribute</key><string>selected</string><key>attributeSetting</key><integer>1</integer></dict>
<dict><key>choiceIdentifier</key><string>start</string><key>choiceAttribute</key><string>selected</string><key>attributeSetting</key><integer>1</integer></dict>
<dict><key>choiceIdentifier</key><string>uninstall</string><key>choiceAttribute</key><string>selected</string><key>attributeSetting</key><integer>1</integer></dict>
</array></plist>`), 0644))
	// This is Apple's read-only choice inspector, not -applyChoiceChangesXML
	// and never an installation. No scripts or payloads are executed.
	command := exec.CommandContext(t.Context(), "/usr/sbin/installer",
		"-showChoicesAfterApplyingChangesXML", changes, "-pkg", pkg, "-target", "/")
	var diagnostic bytes.Buffer
	command.Stderr = &diagnostic
	output, err := command.Output()
	if err != nil && strings.Contains(strings.ToLower(string(output)+diagnostic.String()), "must be run as root") {
		t.Skip("read-only native choice inspection requires privileges on this runner; never elevate")
	}
	require.NoError(t, err, diagnostic.String())
	convert := exec.CommandContext(t.Context(), "/usr/bin/plutil", "-convert", "json", "-o", "-", "-")
	convert.Stdin = bytes.NewReader(output)
	converted, err := convert.CombinedOutput()
	require.NoError(t, err, string(converted))
	var attributes []struct {
		ChoiceIdentifier string `json:"choiceIdentifier"`
		ChoiceAttribute  string `json:"choiceAttribute"`
		AttributeSetting any    `json:"attributeSetting"`
	}
	require.NoError(t, json.Unmarshal(converted, &attributes))
	actual := map[string]int{}
	for _, attribute := range attributes {
		if value, ok := attribute.AttributeSetting.(float64); ok {
			actual[attribute.ChoiceIdentifier+"."+attribute.ChoiceAttribute] = int(value)
		}
	}
	for attribute, expected := range map[string]int{
		"uninstall.selected": 1, "core.selected": 0, "service.enabled": 0, "start.enabled": 0,
	} {
		value, exists := actual[attribute]
		require.True(t, exists, attribute)
		require.Equal(t, expected, value, attribute)
	}
}
