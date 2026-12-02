// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	msiDLL = windows.NewLazySystemDLL("msi.dll")
	msiMu  sync.Mutex // Windows Installer's internal UI level is process-global.
)

type msiHandle uint32

func (h msiHandle) close() { _, _, _ = msiDLL.NewProc("MsiCloseHandle").Call(uintptr(h)) }

func msiInvoke(name string, args ...any) uintptr {
	native := make([]uintptr, len(args))
	for i, arg := range args {
		switch value := arg.(type) {
		case int:
			native[i] = uintptr(value)
		case uintptr:
			native[i] = value
		case msiHandle:
			native[i] = uintptr(value)
		case *uint16:
			native[i] = uintptr(unsafe.Pointer(value))
		case *uint32:
			native[i] = uintptr(unsafe.Pointer(value))
		case *msiHandle:
			native[i] = uintptr(unsafe.Pointer(value))
		case *byte:
			native[i] = uintptr(unsafe.Pointer(value))
		default:
			panic(fmt.Sprintf("unsupported MSI API argument %T", arg))
		}
	}
	code, _, _ := msiDLL.NewProc(name).Call(native...)
	runtime.KeepAlive(args) // Keep UTF-16 strings/buffers alive across the syscall.
	return code
}

func msiCall(name string, args ...any) error {
	code := msiInvoke(name, args...)
	if code != 0 {
		return fmt.Errorf("%s: Windows Installer error %d", name, code)
	}
	return nil
}

func msiString(value string) *uint16 { return windows.StringToUTF16Ptr(value) }

func openDatabase(file string, mode uintptr) (msiHandle, error) {
	var handle msiHandle
	err := msiCall("MsiOpenDatabaseW", msiString(file), mode, &handle)
	return handle, err
}

func (db msiHandle) view(query string) (msiHandle, error) {
	var view msiHandle
	if err := msiCall("MsiDatabaseOpenViewW", db, msiString(query), &view); err != nil {
		return 0, err
	}
	if err := msiCall("MsiViewExecute", uintptr(view), 0); err != nil {
		view.close()
		return 0, err
	}
	return view, nil
}

func (view msiHandle) fetch() (msiHandle, error) {
	var record msiHandle
	code := msiInvoke("MsiViewFetch", view, &record)
	if code == 259 { // ERROR_NO_MORE_ITEMS
		return 0, nil
	}
	if code != 0 {
		return 0, fmt.Errorf("MsiViewFetch: %d", code)
	}
	return record, nil
}

func msiText(proc string, args ...any) (string, error) {
	var length uint32
	call := append(append([]any{}, args...), 0, &length)
	code := msiInvoke(proc, call...)
	if code != 0 && code != 234 {
		return "", fmt.Errorf("%s: %d", proc, code)
	}
	buf := make([]uint16, length+1)
	length++
	call[len(call)-2] = &buf[0]
	code = msiInvoke(proc, call...)
	runtime.KeepAlive(buf)
	if code != 0 {
		return "", fmt.Errorf("%s: %d", proc, code)
	}
	return windows.UTF16ToString(buf), nil
}

func (db msiHandle) rows(query string, columns int) ([][]string, error) {
	view, err := db.view(query)
	if err != nil {
		return nil, err
	}
	defer view.close()
	var rows [][]string
	for {
		record, err := view.fetch()
		if err != nil {
			return nil, err
		}
		if record == 0 {
			return rows, nil
		}
		row := make([]string, columns)
		for i := range row {
			row[i], err = msiText("MsiRecordGetStringW", uintptr(record), uintptr(i+1))
			if err != nil {
				record.close()
				return nil, err
			}
		}
		record.close()
		rows = append(rows, row)
	}
}

func defaultMachineScope(file string) error {
	db, err := openDatabase(file, 1)
	if err != nil {
		return err
	}
	defer db.close()
	view, err := db.view("DELETE FROM `Property` WHERE `Property` = 'MSIINSTALLPERUSER'")
	if err != nil {
		return err
	}
	view.close()
	return msiCall("MsiDatabaseCommit", uintptr(db))
}

type msiSession struct{ handle msiHandle }

func (s msiSession) property(key string) (string, error) {
	return msiText("MsiGetPropertyW", s.handle, msiString(key))
}

func (s msiSession) set(key, value string) error {
	return msiCall("MsiSetPropertyW", s.handle, msiString(key), msiString(value))
}

func (s msiSession) action(name string) error {
	// Deliberate allowlist: inspection must never dispatch install, repair,
	// uninstall, service or UI navigation actions, even with a modified MSI.
	switch name {
	case "AppSearch", "CostInitialize", "FileCost", "CostFinalize",
		"SetPerUserProgramsFolder", "RememberExplicitInstallFolder",
		"InitializeScope", "InitializeEnabledServiceMode", "InitializeDisabledServiceMode",
		"InitializeBinaryOnlyMode", "InitializeAppliedScope":
	default:
		return fmt.Errorf("unsafe MSI inspection action %q", name)
	}
	return msiCall("MsiDoActionW", s.handle, msiString(name))
}

func (s msiSession) condition(value string) (bool, error) {
	if strings.TrimSpace(value) == "" {
		return true, nil
	}
	code := msiInvoke("MsiEvaluateConditionW", s.handle, msiString(value))
	if code > 1 {
		return false, fmt.Errorf("invalid MSI condition %q: %d", value, code)
	}
	return code == 1, nil
}

func (s msiSession) format(value string) (string, error) {
	if value == "{}" {
		return "", nil
	}
	record, _, _ := msiDLL.NewProc("MsiCreateRecord").Call(0)
	if record == 0 {
		return "", fmt.Errorf("MsiCreateRecord failed")
	}
	defer msiHandle(record).close()
	if err := msiCall("MsiRecordSetStringW", record, 0, msiString(value)); err != nil {
		return "", err
	}
	return msiText("MsiFormatRecordW", uintptr(s.handle), record)
}

func (s msiSession) target(key string) (string, error) {
	return msiText("MsiGetTargetPathW", s.handle, msiString(key))
}

func (s msiSession) setTarget(key string) error {
	value, err := s.property(key)
	if err != nil {
		return err
	}
	return msiCall("MsiSetTargetPathW", s.handle, msiString(key), msiString(value))
}

// Inspect uses msi.dll directly. No UI is displayed and no installation runs.
// The optional stage supplies canonical artwork/license files for byte checks.
func Inspect(file, stage string) error {
	msiMu.Lock()
	defer msiMu.Unlock()
	previous, _, _ := msiDLL.NewProc("MsiSetInternalUI").Call(2, 0)
	defer func() { _, _, _ = msiDLL.NewProc("MsiSetInternalUI").Call(previous, 0) }()
	db, err := openDatabase(file, 0)
	if err != nil {
		return err
	}
	defer db.close()
	if err := inspectTables(db, stage); err != nil {
		return err
	}
	return inspectPaths(db, file)
}

func inspectTables(db msiHandle, stage string) error {
	rows, err := db.rows("SELECT `Action` FROM `CustomAction` WHERE `Action` = 'AppSearch' OR `Action` = 'CostInitialize' OR `Action` = 'FileCost' OR `Action` = 'CostFinalize'", 1)
	if err != nil || len(rows) != 0 {
		return fmt.Errorf("inspection must not run custom replacements for standard costing actions: %v", err)
	}
	for _, name := range []string{"SetPerUserProgramsFolder", "RememberExplicitInstallFolder", "InitializeScope", "InitializeEnabledServiceMode", "InitializeDisabledServiceMode", "InitializeBinaryOnlyMode", "InitializeAppliedScope"} {
		rows, err := db.rows("SELECT `Type` FROM `CustomAction` WHERE `Action` = '"+name+"'", 1)
		if err != nil || len(rows) != 1 || rows[0][0] != "51" {
			return fmt.Errorf("inspection only permits property-setting custom action %s: %v", name, err)
		}
	}
	for _, image := range []struct {
		id, name string
		height   int
	}{{"WixUI_Bmp_Banner", "Banner.png", 232}, {"WixUI_Bmp_Dialog", "Welcome.png", 1248}} {
		view, err := db.view("SELECT `Data` FROM `Binary` WHERE `Name` = '" + image.id + "'")
		if err != nil {
			return err
		}
		record, err := view.fetch()
		view.close()
		if err != nil {
			return err
		}
		if record == 0 {
			return fmt.Errorf("missing MSI artwork %s", image.id)
		}
		var data []byte
		for {
			buf := make([]byte, 32768)
			length := uint32(len(buf))
			err = msiCall("MsiRecordReadStream", record, 1, &buf[0], &length)
			if err != nil || length == 0 {
				break
			}
			data = append(data, buf[:length]...)
		}
		record.close()
		if err != nil {
			return err
		}
		config, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil || config.Width != 1972 || config.Height != image.height {
			return fmt.Errorf("MSI artwork %s is not the expected 4x PNG: %v", image.id, err)
		}
		if stage != "" {
			source, err := os.ReadFile(filepath.Join(stage, image.name))
			if err != nil {
				return err
			}
			if sha256.Sum256(source) != sha256.Sum256(data) {
				return fmt.Errorf("embedded %s differs from source", image.name)
			}
		}
	}
	for _, query := range []string{
		"SELECT `Dialog` FROM `Dialog` WHERE `Dialog` = 'LicenseAgreementDlg' OR `Dialog` = 'WelcomeEulaDlg'",
		"SELECT `Property` FROM `Property` WHERE `Property` = 'LicenseAccepted'",
	} {
		rows, err := db.rows(query, 1)
		if err != nil || len(rows) != 0 {
			return fmt.Errorf("unexpected mandatory license UI: %v", err)
		}
	}
	paths, err := db.rows("SELECT `Name`, `Value` FROM `Environment`", 2)
	if err != nil || len(paths) != 2 {
		return fmt.Errorf("expected exactly two scoped PATH entries: %v", err)
	}
	for _, path := range paths {
		if !strings.HasSuffix(path[0], "PATH") || !strings.Contains(path[0], "=") || !strings.Contains(path[0], "-") || path[1] != "[~];[INSTALLFOLDER]" {
			return fmt.Errorf("invalid transactional PATH entry %v", path)
		}
	}
	permissions, err := db.rows("SELECT `MsiLockPermissionsEx`, `LockObject`, `Table` FROM `MsiLockPermissionsEx`", 3)
	if err != nil {
		return err
	}
	expectedPermissions := map[string][2]string{
		"ProtectConfigurationDirectory": {"CONFIGFOLDER", "CreateFolder"},
		"ProtectConfiguration":          {"ConfigurationFile", "File"},
	}
	for _, row := range permissions {
		if expected, ok := expectedPermissions[row[0]]; ok {
			if row[1] != expected[0] || row[2] != expected[1] {
				return fmt.Errorf("invalid configuration permission reference %v", row)
			}
			delete(expectedPermissions, row[0])
		}
	}
	if len(expectedPermissions) != 0 {
		return fmt.Errorf("missing configuration permissions: %v", expectedPermissions)
	}
	for _, property := range []string{"BIFROEST_SCOPE", "BIFROEST_UI_SERVICE_MODE"} {
		rows, err := db.rows("SELECT `Value` FROM `RadioButton` WHERE `Property` = '"+property+"'", 1)
		if err != nil || len(rows) < 2 {
			return fmt.Errorf("invalid radio group %s: %v", property, err)
		}
	}
	return inspectWizard(db, stage)
}

func inspectWizard(db msiHandle, stage string) error {
	for _, item := range [][4]string{
		{"WelcomeDlg", "Next", "NewDialog", "OptionsDlg"},
		{"OptionsDlg", "Back", "NewDialog", "WelcomeDlg"},
		{"OptionsDlg", "License", "SpawnDialog", "LicenseDlg"},
		{"LicenseDlg", "Close", "EndDialog", "Return"},
		{"MaintenanceWelcomeDlg", "Next", "NewDialog", "MaintenanceTypeDlg"},
		{"MaintenanceTypeDlg", "RepairButton", "NewDialog", "VerifyReadyDlg"},
		{"MaintenanceTypeDlg", "RemoveButton", "NewDialog", "VerifyReadyDlg"},
	} {
		rows, err := db.rows(fmt.Sprintf("SELECT `Argument` FROM `ControlEvent` WHERE `Dialog_` = '%s' AND `Control_` = '%s' AND `Event` = '%s'", item[0], item[1], item[2]), 1)
		if err != nil || len(rows) != 1 || rows[0][0] != item[3] {
			return fmt.Errorf("invalid wizard route %v: %v", item, err)
		}
	}
	for _, mode := range []struct{ control, value string }{{"RepairButton", "Repair"}, {"RemoveButton", "Remove"}} {
		rows, err := db.rows("SELECT `Event`, `Argument` FROM `ControlEvent` WHERE `Dialog_` = 'MaintenanceTypeDlg' AND `Control_` = '"+mode.control+"' ORDER BY `Ordering`", 2)
		if err != nil || len(rows) != 2 || rows[0][0] != "[WixUI_InstallMode]" || rows[0][1] != mode.value || rows[1][0] != "NewDialog" {
			return fmt.Errorf("invalid ordered maintenance events for %s: %v", mode.control, err)
		}
	}
	for _, font := range []string{"WixUI_Font_Title", "WixUI_Font_Bigger", "Bifroest_Font_White"} {
		rows, err := db.rows("SELECT `Color` FROM `TextStyle` WHERE `TextStyle` = '"+font+"'", 1)
		if err != nil || len(rows) != 1 || rows[0][0] != "16777215" {
			return fmt.Errorf("invalid artwork contrast for %s: %v", font, err)
		}
	}
	for _, dialog := range []string{"OptionsDlg", "LicenseDlg", "MaintenanceTypeDlg", "VerifyReadyDlg", "ProgressDlg", "FilesInUse", "MsiRMFilesInUse", "OutOfDiskDlg", "OutOfRbDiskDlg"} {
		rows, err := db.rows("SELECT `X`, `Y`, `Width`, `Height`, `Text` FROM `Control` WHERE `Dialog_` = '"+dialog+"' AND `Type` = 'Text' AND `Y` < 44", 5)
		if err != nil || len(rows) == 0 {
			return fmt.Errorf("missing header on %s: %v", dialog, err)
		}
		for _, row := range rows {
			var x, y, width, height int
			_, _ = fmt.Sscan(strings.Join(row[:4], " "), &x, &y, &width, &height)
			if x < 110 || x+width > 355 || y+height > 44 ||
				(!strings.HasPrefix(row[4], `{\WixUI_Font_Title}`) && !strings.HasPrefix(row[4], `{\Bifroest_Font_White}`)) {
				return fmt.Errorf("header overlaps artwork or lacks contrast on %s: %v", dialog, row)
			}
		}
	}
	for _, dialog := range []string{"WelcomeDlg", "MaintenanceWelcomeDlg", "PrepareDlg", "ExitDialog", "FatalError", "UserExit"} {
		rows, err := db.rows("SELECT `Y`, `Height`, `Text` FROM `Control` WHERE `Dialog_` = '"+dialog+"' AND `Type` = 'Text'", 3)
		if err != nil {
			return err
		}
		for _, row := range rows {
			var y, height int
			_, _ = fmt.Sscan(row[0]+" "+row[1], &y, &height)
			aboveArtwork := y >= 12 && y+height <= 42
			belowArtwork := y >= 180 && y+height <= 228
			if !aboveArtwork && !belowArtwork {
				return fmt.Errorf("text overlaps Welcome artwork on %s", dialog)
			}
			if !strings.HasPrefix(row[2], `{\WixUI_Font_Bigger}`) && !strings.HasPrefix(row[2], `{\Bifroest_Font_White}`) {
				return fmt.Errorf("text overlaps Welcome artwork or lacks contrast on %s", dialog)
			}
		}
	}
	if stage != "" {
		rows, err := db.rows("SELECT `Type`, `Text` FROM `Control` WHERE `Dialog_` = 'LicenseDlg' AND `Control` = 'LicenseText'", 2)
		if err != nil || len(rows) != 1 || rows[0][0] != "ScrollableText" {
			return fmt.Errorf("missing scrollable license: %v", err)
		}
		license, err := os.ReadFile(filepath.Join(stage, "payload", "LICENSE"))
		if err != nil {
			return err
		}
		if rows[0][1] != string(LicenseRTF(string(license))) {
			return fmt.Errorf("embedded license differs from the complete canonical LICENSE")
		}
	}
	return nil
}

func openSession(file string) (msiSession, error) {
	var handle msiHandle
	err := msiCall("MsiOpenPackageExW", msiString(file), 1, &handle)
	return msiSession{handle}, err
}

func (s msiSession) options(events [][]string) error {
	for _, event := range events {
		enabled, err := s.condition(event[2])
		if err != nil {
			return err
		}
		if !enabled {
			continue
		}
		if strings.HasPrefix(event[0], "[") && strings.HasSuffix(event[0], "]") {
			value, err := s.format(event[1])
			if err != nil {
				return err
			}
			if err := s.set(strings.Trim(event[0], "[]"), value); err != nil {
				return err
			}
		} else if event[0] == "SetTargetPath" {
			if err := s.setTarget(event[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s msiSession) paths(scope, explicit string) error {
	root, err := s.property("BIFROEST_MACHINE_PROGRAMS")
	if err != nil {
		return err
	}
	if scope == "user" {
		root, err = s.property("LocalAppDataFolder")
		root = filepath.Join(root, "Programs")
	}
	if err != nil {
		return err
	}
	expected := map[string]string{
		"EngityFolder":  filepath.Join(root, "Engity"),
		"INSTALLFOLDER": filepath.Join(root, "Engity", "Bifroest"),
		"LICENSEDIR":    filepath.Join(root, "Engity", "Bifroest", "LICENSES"),
	}
	if explicit != "" {
		expected["INSTALLFOLDER"], expected["LICENSEDIR"] = explicit, filepath.Join(explicit, "LICENSES")
	}
	for key, want := range expected {
		actual, err := s.target(key)
		if err != nil {
			return err
		}
		property, err := s.property(key)
		if err != nil {
			return err
		}
		for _, value := range []string{actual, property} {
			if !strings.EqualFold(strings.TrimRight(value, `\`), strings.TrimRight(want, `\`)) {
				return fmt.Errorf("%s target/property %s: expected %q, got %q", scope, key, want, value)
			}
		}
	}
	return nil
}

func inspectPaths(db msiHandle, file string) error {
	events, err := db.rows("SELECT `Event`, `Argument`, `Condition` FROM `ControlEvent` WHERE `Dialog_` = 'OptionsDlg' AND `Control_` = 'Next' ORDER BY `Ordering`", 3)
	if err != nil {
		return err
	}
	for _, scope := range []string{"machine", "user"} {
		for _, mode := range []string{"enabled", "disabled", "binaries"} {
			if err := inspectPathCase(file, events, scope, mode, ""); err != nil {
				return err
			}
		}
		if err := inspectPathCase(file, events, scope, "binaries", filepath.Join(os.TempDir(), "bifroest-explicit-directory")); err != nil {
			return err
		}
		if err := inspectSilentPathCase(file, scope); err != nil {
			return err
		}
	}
	return nil
}

func inspectSilentPathCase(file, scope string) error {
	session, err := openSession(file)
	if err != nil {
		return err
	}
	defer session.handle.close()
	perUser := ""
	if scope == "user" {
		perUser = "1"
	}
	if err := session.set("ALLUSERS", "2"); err != nil {
		return err
	}
	if err := session.set("MSIINSTALLPERUSER", perUser); err != nil {
		return err
	}
	for _, action := range []string{"AppSearch", "CostInitialize", "FileCost"} {
		if err := session.action(action); err != nil {
			return err
		}
	}
	if scope == "user" {
		if err := session.action("SetPerUserProgramsFolder"); err != nil {
			return err
		}
	}
	if err := session.action("CostFinalize"); err != nil {
		return err
	}
	return session.paths(scope, "")
}

func inspectPathCase(file string, events [][]string, scope, mode, explicit string) error {
	session, err := openSession(file)
	if err != nil {
		return err
	}
	defer session.handle.close()
	for key, value := range map[string]string{"ALLUSERS": "2", "MSIINSTALLPERUSER": "", "BIFROEST_UI_APPLIED_SCOPE": "machine"} {
		if err := session.set(key, value); err != nil {
			return err
		}
	}
	if err := session.action("AppSearch"); err != nil {
		return err
	}
	if explicit != "" {
		if err := session.set("INSTALLFOLDER", explicit); err != nil {
			return err
		}
		if err := session.action("RememberExplicitInstallFolder"); err != nil {
			return err
		}
	}
	for _, action := range []string{"CostInitialize", "FileCost", "CostFinalize"} {
		if err := session.action(action); err != nil {
			return err
		}
	}
	for _, current := range []string{scope, "user", "machine"} {
		if err := session.set("BIFROEST_SCOPE", current); err != nil {
			return err
		}
		if err := session.set("BIFROEST_UI_SERVICE_MODE", mode); err != nil {
			return err
		}
		if err := session.options(events); err != nil {
			return err
		}
		if err := session.paths(current, explicit); err != nil {
			return err
		}
		install, _ := session.property("BIFROEST_INSTALLSERVICE")
		start, _ := session.property("BIFROEST_STARTSERVICE")
		wantInstall, wantStart := "0", "0"
		if current == "machine" && mode != "binaries" {
			wantInstall = "1"
			if mode == "enabled" {
				wantStart = "1"
			}
		}
		if install != wantInstall || start != wantStart {
			return fmt.Errorf("invalid service mapping for %s/%s: %s/%s", current, mode, install, start)
		}
	}
	return nil
}
