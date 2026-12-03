// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/xml"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMSIWizardArtworkUsesHighResolutionPNGs(t *testing.T) {
	for name, height := range map[string]int{"Banner.png": 232, "Welcome.png": 1248} {
		t.Run(name, func(t *testing.T) {
			file, err := os.Open(filepath.Join("..", "..", "contrib", "packages", "msi", name))
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			config, err := png.DecodeConfig(file)
			require.NoError(t, err)
			require.Equal(t, 1972, config.Width)
			require.Equal(t, height, config.Height, "preserve the supplied 4x source, not a resampled ICO")
		})
	}
}

func TestMSIWizardUsesStandardDialogsWithOptionalModalLicense(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "contrib", "packages", "msi", "Dialogs.wxs"))
	require.NoError(t, err)
	type publish struct {
		Dialog    string `xml:"Dialog,attr"`
		Control   string `xml:"Control,attr"`
		Property  string `xml:"Property,attr"`
		Event     string `xml:"Event,attr"`
		Value     string `xml:"Value,attr"`
		Condition string `xml:"Condition,attr"`
	}
	type control struct {
		ID      string    `xml:"Id,attr"`
		Type    string    `xml:"Type,attr"`
		Default string    `xml:"Default,attr"`
		Cancel  string    `xml:"Cancel,attr"`
		Bitmap  string    `xml:"Text,attr"`
		Events  []publish `xml:"Publish"`
		Text    struct {
			Source string `xml:"SourceFile,attr"`
		} `xml:"Text"`
	}
	var document struct {
		Fragment struct {
			Variables []struct {
				ID    string `xml:"Id,attr"`
				Value string `xml:"Value,attr"`
			} `xml:"WixVariable"`
			UI struct {
				References []struct {
					ID string `xml:"Id,attr"`
				} `xml:"DialogRef"`
				Dialogs []struct {
					ID       string    `xml:"Id,attr"`
					Controls []control `xml:"Control"`
				} `xml:"Dialog"`
				Publishes []publish `xml:"Publish"`
				Sequence  struct {
					Shows []struct {
						Dialog    string `xml:"Dialog,attr"`
						After     string `xml:"After,attr"`
						Condition string `xml:"Condition,attr"`
					} `xml:"Show"`
				} `xml:"InstallUISequence"`
			} `xml:"UI"`
			Reference struct {
				ID string `xml:"Id,attr"`
			} `xml:"UIRef"`
		} `xml:"Fragment"`
	}
	require.NoError(t, xml.Unmarshal(raw, &document))
	artwork := map[string]string{}
	for _, variable := range document.Fragment.Variables {
		artwork[variable.ID] = variable.Value
	}
	require.Equal(t, map[string]string{
		"WixUIBannerBmp": "Banner.png",
		"WixUIDialogBmp": "Welcome.png",
	}, artwork, "replace the standard artwork without replacing the standard dialogs")
	require.Equal(t, "WixUI_Common", document.Fragment.Reference.ID)
	references := map[string]bool{}
	for _, reference := range document.Fragment.UI.References {
		references[reference.ID] = true
	}
	for _, name := range []string{"WelcomeDlg", "VerifyReadyDlg", "MaintenanceWelcomeDlg", "MaintenanceTypeDlg", "ProgressDlg", "ExitDialog", "FatalError", "UserExit"} {
		require.True(t, references[name], "reuse the real standard %s, not a homemade replacement", name)
	}
	dialogs := map[string]map[string]control{}
	for _, dialog := range document.Fragment.UI.Dialogs {
		require.Contains(t, []string{"OptionsDlg", "LicenseDlg"}, dialog.ID, "only these pages need custom controls")
		dialogs[dialog.ID] = map[string]control{}
		for _, control := range dialog.Controls {
			require.NotEqual(t, "CheckBox", control.Type, "the license is information, not an acceptance gate")
			dialogs[dialog.ID][control.ID] = control
		}
	}
	require.Len(t, dialogs, 2)
	for _, dialog := range dialogs {
		require.Equal(t, "Bitmap", dialog["BannerBitmap"].Type)
		require.Equal(t, "WixUI_Bmp_Banner", dialog["BannerBitmap"].Bitmap)
	}
	require.Equal(t, []publish{{Event: "SpawnDialog", Value: "LicenseDlg"}}, dialogs["OptionsDlg"]["License"].Events)
	require.Equal(t, "ScrollableText", dialogs["LicenseDlg"]["LicenseText"].Type)
	require.Equal(t, `payload\LICENSE.rtf`, dialogs["LicenseDlg"]["LicenseText"].Text.Source)
	close := dialogs["LicenseDlg"]["Close"]
	require.Equal(t, "yes", close.Default)
	require.Equal(t, "yes", close.Cancel)
	require.Equal(t, []publish{{Event: "EndDialog", Value: "Return"}}, close.Events, "close the modal viewer, not the wizard")
	require.NotContains(t, string(raw), "LicenseAccepted")
	require.NotContains(t, string(raw), "LicenseAgreementDlg")
	require.Contains(t, document.Fragment.UI.Publishes, publish{Dialog: "WelcomeDlg", Control: "Next", Event: "NewDialog", Value: "OptionsDlg"})
	for _, button := range []string{"RepairButton", "RemoveButton"} {
		require.Contains(t, document.Fragment.UI.Publishes, publish{Dialog: "MaintenanceTypeDlg", Control: button, Event: "NewDialog", Value: "VerifyReadyDlg"})
	}
	for _, show := range document.Fragment.UI.Sequence.Shows {
		switch show.Dialog {
		case "override WelcomeDlg":
			require.Equal(t, "CostFinalize", show.After)
			require.Equal(t, "NOT Installed AND NOT REMOVE", show.Condition)
		case "override MaintenanceWelcomeDlg":
			require.Equal(t, "Installed AND NOT REMOVE AND NOT REINSTALL", show.Condition)
		default:
			t.Fatalf("unexpected wizard entry point %s", show.Dialog)
		}
	}
}

func TestMSILicenseRTFEscapesTextAndPreservesCanonicalLicense(t *testing.T) {
	actual := string(msiLicenseRTF("\\ {text}\r\nBifröst\t😀"))
	require.Contains(t, actual, "\\\\ \\{text\\}\\par\n")
	require.Contains(t, actual, `Bifr\u246?st\tab \u-10179?\u-8704?`)
	require.Equal(t, byte('}'), actual[len(actual)-1])
	license, err := os.ReadFile(filepath.Join("..", "..", "LICENSE"))
	require.NoError(t, err)
	rtf := string(msiLicenseRTF(string(license)))
	require.Contains(t, rtf, "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION")
	require.Contains(t, rtf, "APPENDIX: How to apply the Apache License to your work.")
	require.Contains(t, rtf, "limitations under the License.")
}
