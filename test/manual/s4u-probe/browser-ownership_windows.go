//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/engity-com/bifroest/test/nanoserver/browserfixture"
)

func browserTokenOwner(token windows.Token) (string, error) {
	buffer, err := browserPrivilegeInformation(token, windows.TokenOwner)
	if err != nil {
		return "", err
	}
	// TOKEN_OWNER is one SID pointer, not the token object's security descriptor.
	type tokenOwner struct{ SID *windows.SID }
	if len(buffer) < int(unsafe.Sizeof(tokenOwner{})) {
		return "", fmt.Errorf("incomplete token default owner")
	}
	owner := (*tokenOwner)(unsafe.Pointer(&buffer[0]))
	value, err := browserOwnerSID(owner.SID)
	runtime.KeepAlive(buffer)
	return value, err
}

func browserOwnerSID(sid *windows.SID) (string, error) {
	if sid == nil || !sid.IsValid() {
		return "", fmt.Errorf("missing or invalid owner SID")
	}
	value := sid.String()
	if value == "" {
		return "", fmt.Errorf("cannot stringify owner SID")
	}
	return value, nil
}

func browserSecurityDescriptorOwner(descriptor *windows.SECURITY_DESCRIPTOR) (string, error) {
	if descriptor == nil {
		return "", fmt.Errorf("missing owner security descriptor")
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	value, err := browserOwnerSID(owner)
	runtime.KeepAlive(descriptor)
	return value, err
}

func browserFreshFileOwner(profile string) (_ string, resultErr error) {
	// CREATE_NEW via CreateTemp: an existing marker's owner must not mask the
	// default applied to a genuinely new object. Never set its owner or ACL.
	file, err := os.CreateTemp(profile, "bifroest-privilege-owner-*")
	if err != nil {
		return "", err
	}
	defer func() {
		resultErr = errors.Join(resultErr, file.Close(), os.Remove(file.Name()))
	}()
	descriptor, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	return browserSecurityDescriptorOwner(descriptor)
}

func browserProcessOwners(pty bool) (_ []browserfixture.ProcessOwner, resultErr error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer func() { resultErr = errors.Join(resultErr, windows.CloseHandle(snapshot)) }()
	processes := make(map[uint32]windows.ProcessEntry32)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		processes[entry.ProcessID] = entry
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	roles := []string{"probe", "shell"}
	if pty {
		roles = append(roles, "relay")
	}
	pid := uint32(os.Getpid())
	var result []browserfixture.ProcessOwner
	for _, role := range roles {
		process, ok := processes[pid]
		if !ok {
			return nil, fmt.Errorf("missing %s process PID %d in snapshot", role, pid)
		}
		owner, err := browserProcessObjectOwner(pid)
		if err != nil {
			return nil, fmt.Errorf("%s PID %d: %w", role, pid, err)
		}
		result = append(result, browserfixture.ProcessOwner{
			Role: role, PID: pid, ParentPID: process.ParentProcessID,
			Image: windows.UTF16ToString(process.ExeFile[:]), OwnerSID: owner,
		})
		pid = process.ParentProcessID
	}
	return result, nil
}

func browserProcessObjectOwner(pid uint32) (_ string, resultErr error) {
	// READ_CONTROL only; no SeDebugPrivilege, owner changes, or DACL changes.
	handle, err := windows.OpenProcess(windows.READ_CONTROL, false, pid)
	if err != nil {
		return "", err
	}
	defer func() { resultErr = errors.Join(resultErr, windows.CloseHandle(handle)) }()
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	return browserSecurityDescriptorOwner(descriptor)
}

func printBrowserSFTPFileOwner(path string) error {
	// Independently inspect the file created by the real SFTP subprocess, only
	// as the guarded disposable-container controller, never on a host.
	if _, err := readBrowserFixture(); err != nil {
		return err
	}
	if filepath.Base(path) != "privilege-sftp-control.txt" {
		return fmt.Errorf("not the SFTP ownership control file")
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, err := browserSecurityDescriptorOwner(descriptor)
	if err != nil {
		return err
	}
	_, err = fmt.Println(owner)
	return err
}
