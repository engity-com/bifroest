//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/engity-com/bifroest/test/nanoserver/browserfixture"
)

func prepareBrowserPrivilegeAccount(fixture browserfixture.Fixture) error {
	// Never provision privileged test identities on a host. This requires the
	// owned image marker AND the container-specific ContainerAdministrator SID.
	if err := requireBrowserContainer(); err != nil {
		return err
	}
	if _, err := browserPrivilegeConfiguration(fixture.Root, fixture.User, fixture.SID, fixture.PrivilegeLevel); err != nil {
		return err
	}
	sid, err := windows.StringToSid(fixture.SID)
	if err != nil {
		return err
	}
	member := struct{ SID *windows.SID }{sid}
	for _, kind := range []windows.WELL_KNOWN_SID_TYPE{windows.WinBuiltinAdministratorsSid, windows.WinBuiltinPowerUsersSid} {
		group, err := windows.CreateWellKnownSid(kind)
		if err != nil {
			return err
		}
		name, _, _, err := group.LookupAccount("")
		if err != nil {
			return err
		}
		namePtr, err := windows.UTF16PtrFromString(name)
		if err != nil {
			return err
		}
		status, _, _ := windows.NewLazySystemDLL("netapi32.dll").NewProc("NetLocalGroupAddMembers").Call(
			0, uintptr(unsafe.Pointer(namePtr)), 0, uintptr(unsafe.Pointer(&member)), 1)
		runtime.KeepAlive(namePtr)
		runtime.KeepAlive(member)
		if status != 0 {
			return fmt.Errorf("add owned container account to privileged group: %d", status)
		}
	}
	return nil
}

func browserPrivilegeInformation(token windows.Token, class uint32) ([]byte, error) {
	var size uint32
	if err := windows.GetTokenInformation(token, class, nil, 0, &size); err != windows.ERROR_INSUFFICIENT_BUFFER || size == 0 {
		return nil, fmt.Errorf("query independent privilege observation size: %v", err)
	}
	buffer := make([]byte, size)
	if err := windows.GetTokenInformation(token, class, &buffer[0], size, &size); err != nil {
		return nil, err
	}
	return buffer, nil
}

func printBrowserPrivileges(protectedPath string) error {
	// Observe the selected user's token, process chain and profile controls.
	// Account and service mutations remain exclusively in the guarded bootstrap.
	token := windows.GetCurrentProcessToken()
	integrity, err := browserPrivilegeInformation(token, windows.TokenIntegrityLevel)
	if err != nil {
		return err
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&integrity[0]))
	if label.Label.Sid == nil || !label.Label.Sid.IsValid() || label.Label.Sid.SubAuthorityCount() != 1 {
		return fmt.Errorf("invalid child integrity SID")
	}
	state := &browserfixture.Privileges{
		Integrity:        label.Label.Sid.SubAuthority(0),
		Groups:           make(map[string]uint32),
		ElevatedMetadata: token.IsElevated(),
	}
	runtime.KeepAlive(integrity)
	groups, err := token.GetTokenGroups()
	if err != nil {
		return err
	}
	for _, group := range groups.AllGroups() {
		state.Groups[group.Sid.String()] = group.Attributes
	}
	raw, err := browserPrivilegeInformation(token, windows.TokenPrivileges)
	if err != nil {
		return err
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&raw[0]))
	state.PrivilegeCount = privileges.PrivilegeCount
	name, err := windows.UTF16PtrFromString("SeChangeNotifyPrivilege")
	if err != nil {
		return err
	}
	var traverse windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &traverse); err != nil {
		return err
	}
	state.OnlyTraversePrivilege = true
	for _, privilege := range privileges.AllPrivileges() {
		if privilege.Luid != traverse {
			state.OnlyTraversePrivilege = false
		}
	}
	runtime.KeepAlive(raw)
	content, readErr := os.ReadFile(protectedPath)
	state.ProtectedReadable = readErr == nil && string(content) == "admin-only-control"
	state.ProtectedDenied = errors.Is(readErr, windows.ERROR_ACCESS_DENIED)
	if readErr != nil && !state.ProtectedDenied {
		return fmt.Errorf("unexpected protected control read failure: %w", readErr)
	}
	if state.ProtectedDenied {
		// Retain the exact native error, including path and localized Windows
		// message, only after confirming ERROR_ACCESS_DENIED independently.
		state.ProtectedReadError = readErr.Error()
	}
	probe, err := browserProbe("privileges", "privilege-profile-control")
	if err != nil {
		return err
	}
	state.TokenOwnerSID, err = browserTokenOwner(token)
	if err != nil {
		return fmt.Errorf("observe token default owner: %w", err)
	}
	state.FileOwnerSID, err = browserFreshFileOwner(probe.Profile)
	if err != nil {
		return fmt.Errorf("observe new file owner: %w", err)
	}
	state.ProcessOwners, err = browserProcessOwners(probe.Pty)
	if err != nil {
		return fmt.Errorf("observe process object owners: %w", err)
	}
	probe.Privileges = state
	line, err := browserfixture.Encode(probe)
	if err != nil {
		return err
	}
	_, err = fmt.Println(line)
	return err
}
