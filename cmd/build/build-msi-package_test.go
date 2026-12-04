// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInstallerVersionOrdering(t *testing.T) {
	cases := map[string]string{
		"v0.0.0-alpha1": "0.0.1",
		"v0.7.8-alpha1": "0.7.2049",
		"v0.7.8-beta1":  "0.7.2113",
		"v0.7.8":        "0.7.2303",
		"0.7.9-alpha1":  "0.7.2305",
		"255.255.255":   "255.255.65535",
	}
	for input, expected := range cases {
		actual, err := installerVersion(input)
		require.NoError(t, err, input)
		require.Equal(t, expected, actual)
	}
	for _, invalid := range []string{"development", "v256.0.0", "1.256.0", "1.0.256", "1.2.3-beta64", "1.2.3-alpha0", "1.2.3-rc1", "v01.2.3"} {
		_, err := installerVersion(invalid)
		require.Error(t, err, invalid)
	}
}

func TestMSIPackageSources(t *testing.T) {
	for _, file := range []string{"Package.wxs", "Dialogs.wxs"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "packages", "msi", file))
		require.NoError(t, err)
		decoder := xml.NewDecoder(strings.NewReader(string(raw)))
		for {
			_, err := decoder.Token()
			if err == io.EOF {
				break
			}
			require.NoError(t, err, file)
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "packages", "msi", "Package.wxs"))
	require.NoError(t, err)
	source := string(raw)
	require.Contains(t, source, `Scope="perUserOrMachine"`)
	require.Contains(t, source, `CompressionLevel="high"`)
	require.Contains(t, source, `<Icon Id="BifroestIcon.ico" SourceFile="payload\bifroest.ico" />`)
	require.Contains(t, source, `<Property Id="ARPPRODUCTICON" Value="BifroestIcon.ico" />`)
	require.Contains(t, source, `Permanent="yes" NeverOverwrite="yes"`)
	require.Contains(t, source, `Start="auto"`)
	require.Contains(t, source, `start= disabled`)
	require.Contains(t, source, `Id="EngityFolder" Action="SetPerUserProgramsFolder"`)
	require.Contains(t, source, `Value="[LocalAppDataFolder]Programs\Engity" Before="CostFinalize" Sequence="both"`)
	require.NotContains(t, source, "PowerShell")
	require.NotContains(t, source, "setup.exe")
	_, sequence, ok := strings.Cut(source, "<InstallExecuteSequence>")
	require.True(t, ok)
	sequence, _, ok = strings.Cut(sequence, "</InstallExecuteSequence>")
	require.True(t, ok)
	for _, line := range strings.Split(sequence, "\n") {
		if strings.Contains(line, "Condition=") {
			require.Contains(t, line, "ALLUSERS = 1", "machine operations must never run for per-user installs")
		}
	}
}

func TestMSIServiceModesUseRadioButtonsAndFixedUserMode(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "packages", "msi", "Dialogs.wxs"))
	require.NoError(t, err)
	var document struct {
		Fragment struct {
			UI struct {
				Properties []struct {
					ID    string `xml:"Id,attr"`
					Value string `xml:"Value,attr"`
				} `xml:"Property"`
				Dialogs []struct {
					ID       string `xml:"Id,attr"`
					Controls []struct {
						ID            string `xml:"Id,attr"`
						Type          string `xml:"Type,attr"`
						Property      string `xml:"Property,attr"`
						Text          string `xml:"Text,attr"`
						ShowCondition string `xml:"ShowCondition,attr"`
						HideCondition string `xml:"HideCondition,attr"`
						Group         struct {
							Buttons []struct {
								Value string `xml:"Value,attr"`
							} `xml:"RadioButton"`
						} `xml:"RadioButtonGroup"`
					} `xml:"Control"`
				} `xml:"Dialog"`
			} `xml:"UI"`
		} `xml:"Fragment"`
	}
	require.NoError(t, xml.Unmarshal(raw, &document))
	defaults := map[string]string{}
	for _, property := range document.Fragment.UI.Properties {
		defaults[property.ID] = property.Value
	}
	require.Equal(t, "enabled", defaults["BIFROEST_UI_SERVICE_MODE"])
	require.NotContains(t, defaults, "BIFROEST_UI_USER_MODE")
	found := map[string]bool{}
	for _, dialog := range document.Fragment.UI.Dialogs {
		if dialog.ID != "OptionsDlg" {
			continue
		}
		for _, control := range dialog.Controls {
			require.NotEqual(t, "CheckBox", control.Type)
			if control.Type == "RadioButtonGroup" {
				require.GreaterOrEqual(t, len(control.Group.Buttons), 2, "MSI error 2855: %s/%s", dialog.ID, control.ID)
			}
			var values []string
			for _, button := range control.Group.Buttons {
				values = append(values, button.Value)
			}
			switch control.ID {
			case "ServiceMode":
				require.Equal(t, "RadioButtonGroup", control.Type)
				require.Equal(t, "BIFROEST_UI_SERVICE_MODE", control.Property)
				require.Equal(t, []string{"enabled", "disabled", "binaries"}, values)
				require.Equal(t, `BIFROEST_SCOPE = "machine"`, control.ShowCondition)
				require.Equal(t, `BIFROEST_SCOPE = "user"`, control.HideCondition)
				found[control.ID] = true
			case "UserMode":
				require.Equal(t, "Text", control.Type)
				require.Empty(t, control.Property)
				require.Contains(t, control.Text, "no service")
				require.Empty(t, values)
				require.Equal(t, `BIFROEST_SCOPE = "user"`, control.ShowCondition)
				require.Equal(t, `BIFROEST_SCOPE = "machine"`, control.HideCondition)
				found[control.ID] = true
			}
		}
	}
	require.Equal(t, map[string]bool{"ServiceMode": true, "UserMode": true}, found)
	require.NotContains(t, string(raw), "BIFROEST_UI_INSTALLSERVICE")
	require.NotContains(t, string(raw), "BIFROEST_UI_STARTSERVICE")
}

func TestMSIPathUsesScopedTransactionalEnvironmentEntries(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "packages", "msi", "Package.wxs"))
	require.NoError(t, err)
	var document struct {
		Package struct {
			Components []struct {
				ID           string `xml:"Id,attr"`
				Condition    string `xml:"Condition,attr"`
				Environments []struct {
					Name      string `xml:"Name,attr"`
					Value     string `xml:"Value,attr"`
					Action    string `xml:"Action,attr"`
					Part      string `xml:"Part,attr"`
					System    string `xml:"System,attr"`
					Permanent string `xml:"Permanent,attr"`
				} `xml:"Environment"`
			} `xml:"Component"`
		} `xml:"Package"`
	}
	require.NoError(t, xml.Unmarshal(raw, &document))
	found := map[string]bool{}
	for _, component := range document.Package.Components {
		for _, environment := range component.Environments {
			require.Equal(t, "PATH", environment.Name)
			require.Equal(t, "[INSTALLFOLDER]", environment.Value)
			require.Equal(t, "set", environment.Action)
			require.Equal(t, "last", environment.Part)
			require.Equal(t, "no", environment.Permanent)
			switch component.ID {
			case "InstallerSettings":
				require.Equal(t, "ALLUSERS = 1", component.Condition)
				require.Equal(t, "yes", environment.System)
			case "UserPath":
				require.Equal(t, "NOT ALLUSERS", component.Condition)
				require.Equal(t, "no", environment.System)
			default:
				t.Fatalf("unexpected PATH component %s", component.ID)
			}
			found[component.ID] = true
		}
	}
	require.Equal(t, map[string]bool{"InstallerSettings": true, "UserPath": true}, found)
}

func TestMSISigningAndPackagingReuseTheExistingBinaryJob(t *testing.T) {
	jobs := readGoJobsWorkflow(t)
	require.NotContains(t, jobs, "windows-packages")
	job := jobs["binary-host"]
	require.Equal(t, map[string]string{"contents": "read", "id-token": "write"}, job.Permissions)
	build := goJobsStepContaining(t, job, "mise run build:go:binary")
	require.Empty(t, job.Steps[build].If, "Go decides which native stages to run")
	for _, parameter := range []string{"CLIENT_ID", "TENANT_ID", "ENDPOINT", "ACCOUNT", "PROFILE", "SUBJECT"} {
		require.Equal(t, "${{ vars.AZURE_SIGNING_"+parameter+" }}", job.Steps[build].Env["BIFROEST_AZURE_SIGNING_"+parameter])
	}
	upload := -1
	for i, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			upload = i
		}
	}
	require.Greater(t, upload, build)
	require.Equal(t, "binary-${{ matrix.os }}-${{ matrix.arch }}", job.Steps[upload].With["name"])
	require.Equal(t, "var/dist", job.Steps[upload].With["path"])
	for _, job := range jobs {
		for _, step := range job.Steps {
			require.False(t, strings.HasPrefix(step.Uses, "azure/login@"), "Go obtains OIDC credentials directly")
			require.NotContains(t, step.Run, "--windows.sign")
			require.NotContains(t, step.Run, "--windows.msi")
			require.NotContains(t, step.Run, "mise run build:go:package", "no second packaging invocation in CI")
		}
	}
	raw, err := os.ReadFile("../../.github/workflows/build.yml")
	require.NoError(t, err)
	require.Contains(t, string(raw), "BIFROEST_SIGN: ${{ inputs.package-sign }}")
	require.NotContains(t, string(raw), "windows_packages")
	require.NotContains(t, string(raw), "pull_request.labels")
	require.NotContains(t, string(raw), "BIFROEST_WINDOWS_MSI")
	require.NotContains(t, string(raw), "BIFROEST_AZURE_SIGNING_DLIB", "MISE provides the client, not a workflow-owned path")
	require.NotContains(t, string(raw), "BIFROEST_SIGNTOOL", "MISE provides SignTool on PATH")
	for _, file := range []string{"ci.yml", "release.yml"} {
		raw, err := os.ReadFile("../../.github/workflows/" + file)
		require.NoError(t, err)
		if file == "ci.yml" {
			require.Contains(t, string(raw), "package-sign: ${{ needs.evaluate.outputs.package-sign == 'true' }}")
		} else {
			require.Contains(t, string(raw), "package-sign: true")
		}
		require.Contains(t, string(raw), "${{ steps.refs.outputs.package-sign }}")
		require.NotContains(t, string(raw), "windows_packages")
	}
	pr := readGoJobsWorkflowFile(t, "ci.yml")["build"]
	require.Contains(t, pr.If, "needs.evaluate.outputs.package-sign == 'true'", "the label also requests packages for docs-only changes")
	require.Contains(t, pr.With["upload_dist"], "needs.evaluate.outputs.package-sign == 'true'", "opt-in packages are downloadable without publishing")
}

func TestMSIExecutionUsesGoWithoutShellOrMise(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, directory := range []string{filepath.Join(root, "internal", "build", "windows"), filepath.Join(root, "cmd", "build")} {
		entries, err := os.ReadDir(directory)
		require.NoError(t, err)
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") || strings.HasPrefix(entry.Name(), "dependencies") {
				continue // dependency-update tooling is not the build/package pipeline
			}
			raw, err := os.ReadFile(filepath.Join(directory, entry.Name()))
			require.NoError(t, err)
			for _, forbidden := range []string{`CommandContext(ctx, "mise"`, `CommandContext(ctx, "powershell"`, `CommandContext(ctx, "pwsh"`, "windowsBuildTask("} {
				require.NotContains(t, string(raw), forbidden, entry.Name())
			}
		}
	}
}
