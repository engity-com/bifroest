//go:build windows

package environment

import (
	"fmt"
	"runtime"
	"unsafe"

	log "github.com/echocat/slf4g"
	"golang.org/x/sys/windows"

	"github.com/engity-com/bifroest/pkg/configuration"
)

var localCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// Match the privileged local aliases filtered for a standard-user session,
// including the synthetic SID identifying local administrator accounts.
var localPrivilegedGroupSIDs = [...]string{
	"S-1-5-32-544", // Administrators
	"S-1-5-32-547", // Power Users
	"S-1-5-32-548", // Account Operators
	"S-1-5-32-549", // Server Operators
	"S-1-5-32-550", // Print Operators
	"S-1-5-32-551", // Backup Operators
	"S-1-5-32-552", // Replicator
	"S-1-5-114",    // Local account and member of Administrators
}

const localMediumIntegrity = 0x2000

func (account windowsLocalAccount) logonWithPrivileges(level configuration.PrivilegeLevel) (windows.Token, func(), error) {
	if err := level.Validate(); err != nil {
		return 0, nil, err
	}
	profileToken, releaseProfile, err := account.logon()
	if err != nil {
		return 0, nil, err
	}
	value, err := localSessionPrivilegeToken(uintptr(profileToken), level, localPrivilegeTokenOperations{
		restrict:           restrictLocalWindowsToken,
		prepareDefaultDACL: prepareLocalWindowsTokenDefaultDACL,
		limitIntegrity:     limitLocalWindowsTokenIntegrity,
		verify:             verifyLocalWindowsStandardToken,
		closeToken:         func(value uintptr) error { return windows.Token(value).Close() },
	})
	if err != nil {
		releaseProfile()
		return 0, nil, err
	}
	token := windows.Token(value)
	if token == profileToken {
		return token, releaseProfile, nil
	}
	return token, func() {
		// Unload the profile with its original token, after all children exit.
		defer releaseProfile()
		if err := token.Close(); err != nil {
			log.WithError(err).With("user", account.Name).Warn("cannot close restricted local account token")
		}
	}, nil
}

func restrictLocalWindowsToken(source uintptr) (uintptr, error) {
	if err := localCreateRestrictedToken.Find(); err != nil {
		return 0, err
	}
	groups := make([]windows.SIDAndAttributes, len(localPrivilegedGroupSIDs))
	for i, value := range localPrivilegedGroupSIDs {
		sid, err := windows.StringToSid(value)
		if err != nil {
			return 0, err
		}
		groups[i].Sid = sid
	}
	var result windows.Token
	// DISABLE_MAX_PRIVILEGE removes every privilege except SeChangeNotifyPrivilege.
	// Disabled SIDs become deny-only, so existing deny ACEs continue to apply.
	ok, _, callErr := localCreateRestrictedToken.Call(source, 1, uintptr(len(groups)),
		uintptr(unsafe.Pointer(&groups[0])), 0, 0, 0, 0, uintptr(unsafe.Pointer(&result)))
	runtime.KeepAlive(groups)
	if ok == 0 {
		return uintptr(result), fmt.Errorf("CreateRestrictedToken: %w", localS4UCallError(callErr))
	}
	return uintptr(result), nil
}

func localWindowsTokenInformation(token windows.Token, class uint32) ([]byte, error) {
	size := uint32(64)
	for {
		buffer := make([]byte, size)
		err := windows.GetTokenInformation(token, class, &buffer[0], uint32(len(buffer)), &size)
		if err == nil {
			return buffer[:size], nil
		}
		if err != windows.ERROR_INSUFFICIENT_BUFFER || size <= uint32(len(buffer)) {
			return nil, err
		}
	}
}

// TOKEN_DEFAULT_DACL contains one ACL pointer into the information buffer.
type localWindowsTokenDefaultDACL struct{ ACL *windows.ACL }

func localWindowsDefaultDACL(token windows.Token) (*windows.ACL, error) {
	buffer, err := localWindowsTokenInformation(token, windows.TokenDefaultDacl)
	if err != nil {
		return nil, err
	}
	if len(buffer) < int(unsafe.Sizeof(localWindowsTokenDefaultDACL{})) {
		return nil, fmt.Errorf("incomplete token default DACL")
	}
	acl := (*localWindowsTokenDefaultDACL)(unsafe.Pointer(&buffer[0])).ACL
	if acl == nil {
		return nil, fmt.Errorf("missing token default DACL")
	}
	return acl, nil
}

func prepareLocalWindowsTokenDefaultDACL(value uintptr) error {
	token := windows.Token(value)
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	if user.User.Sid == nil || !user.User.Sid.IsValid() {
		return fmt.Errorf("invalid account SID for token default DACL")
	}
	acl, err := localWindowsDefaultDACL(token)
	if err != nil {
		return err
	}
	// An administrative S4U token can default to Administrators/SYSTEM only.
	// CreateRestrictedToken keeps that DACL even though Administrators is now
	// deny-only. New process/startup objects must also be accessible to the
	// account itself. Merge, rather than replace, to preserve existing denies.
	// This changes only defaults for NEW objects, never existing object ACLs,
	// token ownership, group membership, or privileges.
	var pin runtime.Pinner
	pin.Pin(user.User.Sid)
	defer pin.Unpin()
	merged, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_ALL,
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(user.User.Sid),
		},
	}}, acl)
	runtime.KeepAlive(acl)
	if err != nil {
		return fmt.Errorf("merge account access into default DACL: %w", err)
	}
	info := localWindowsTokenDefaultDACL{ACL: merged}
	err = windows.SetTokenInformation(token, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	runtime.KeepAlive(merged)
	return err
}

func localWindowsTokenIntegrity(token windows.Token) (uint32, error) {
	buffer, err := localWindowsTokenInformation(token, windows.TokenIntegrityLevel)
	if err != nil {
		return 0, err
	}
	if len(buffer) < int(unsafe.Sizeof(windows.Tokenmandatorylabel{})) {
		return 0, fmt.Errorf("incomplete token integrity label")
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buffer[0]))
	sid := label.Label.Sid
	if sid == nil || !sid.IsValid() || sid.IdentifierAuthority() != windows.SECURITY_MANDATORY_LABEL_AUTHORITY || sid.SubAuthorityCount() != 1 {
		return 0, fmt.Errorf("invalid token integrity SID")
	}
	value := sid.SubAuthority(0)
	runtime.KeepAlive(buffer)
	return value, nil
}

func limitLocalWindowsTokenIntegrity(value uintptr) error {
	token := windows.Token(value)
	integrity, err := localWindowsTokenIntegrity(token)
	if err != nil || integrity <= localMediumIntegrity {
		return err // Never raise an already lower integrity level.
	}
	sid, err := windows.CreateWellKnownSid(windows.WinMediumLabelSid)
	if err != nil {
		return err
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: sid, Attributes: windows.SE_GROUP_INTEGRITY}}
	err = windows.SetTokenInformation(token, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size())
	runtime.KeepAlive(sid)
	return err
}

func verifyLocalWindowsStandardToken(source, restricted uintptr) error {
	original, err := windows.Token(source).GetTokenUser()
	if err != nil {
		return err
	}
	token := windows.Token(restricted)
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	if original.User.Sid == nil || !original.User.Sid.IsValid() || user.User.Sid == nil || !user.User.Sid.IsValid() || !user.User.Sid.Equals(original.User.Sid) {
		return fmt.Errorf("restriction changed the account SID")
	}
	acl, err := localWindowsDefaultDACL(token)
	if err != nil {
		return err
	}
	grantsAccount := false
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, index, &ace); err != nil {
			return err
		}
		if ace.Header.AceType == windows.ACCESS_ALLOWED_ACE_TYPE && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 &&
			ace.Mask&windows.GENERIC_ALL != 0 && (*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(user.User.Sid) {
			grantsAccount = true
		}
	}
	runtime.KeepAlive(acl)
	if !grantsAccount {
		return fmt.Errorf("restricted token default DACL does not grant account access")
	}
	integrity, err := localWindowsTokenIntegrity(token)
	if err != nil {
		return err
	}
	if integrity > localMediumIntegrity {
		return fmt.Errorf("restricted token still has integrity level %#x", integrity)
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return err
	}
	remainingGroups := make(map[string]uint32, groups.GroupCount)
	for _, group := range groups.AllGroups() {
		if group.Sid == nil || !group.Sid.IsValid() {
			return fmt.Errorf("restricted token contains an invalid group SID")
		}
		value := group.Sid.String()
		if value == "" {
			return fmt.Errorf("cannot verify restricted token group SID")
		}
		remainingGroups[value] = group.Attributes
		for _, sid := range localPrivilegedGroupSIDs {
			if value == sid && (group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 ||
				group.Attributes&(windows.SE_GROUP_ENABLED|windows.SE_GROUP_ENABLED_BY_DEFAULT) != 0) {
				return fmt.Errorf("restricted token retains privileged group %s", sid)
			}
		}
	}
	originalGroups, err := windows.Token(source).GetTokenGroups()
	if err != nil {
		return err
	}
	for _, group := range originalGroups.AllGroups() {
		if group.Sid == nil || !group.Sid.IsValid() {
			return fmt.Errorf("original token contains an invalid group SID")
		}
		value := group.Sid.String()
		if value == "" {
			return fmt.Errorf("cannot verify original token group SID")
		}
		for _, sid := range localPrivilegedGroupSIDs {
			if value == sid && remainingGroups[sid]&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 {
				return fmt.Errorf("restriction removed deny-only group %s", sid)
			}
		}
	}
	buffer, err := localWindowsTokenInformation(token, windows.TokenPrivileges)
	if err != nil {
		return err
	}
	if len(buffer) < int(unsafe.Sizeof(uint32(0))) {
		return fmt.Errorf("incomplete token privileges")
	}
	privileges := (*windows.Tokenprivileges)(unsafe.Pointer(&buffer[0]))
	required := unsafe.Offsetof(privileges.Privileges) + uintptr(privileges.PrivilegeCount)*unsafe.Sizeof(windows.LUIDAndAttributes{})
	if required > uintptr(len(buffer)) {
		return fmt.Errorf("incomplete token privilege entries")
	}
	name, err := windows.UTF16PtrFromString("SeChangeNotifyPrivilege")
	if err != nil {
		return err
	}
	var traverse windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &traverse); err != nil {
		return err
	}
	for _, privilege := range privileges.AllPrivileges() {
		// Disabled-but-present privileges could be enabled again by the child.
		if privilege.Luid != traverse {
			return fmt.Errorf("restricted token retains privilege %d:%d", privilege.Luid.HighPart, privilege.Luid.LowPart)
		}
	}
	runtime.KeepAlive(buffer)
	for _, field := range []struct {
		class uint32
		want  uint32
	}{
		{windows.TokenType, windows.TokenPrimary},
		{windows.TokenUIAccess, 0},
	} {
		var value, size uint32
		if err := windows.GetTokenInformation(token, field.class, (*byte)(unsafe.Pointer(&value)), uint32(unsafe.Sizeof(value)), &size); err != nil {
			return err
		}
		if size != uint32(unsafe.Sizeof(value)) || value != field.want {
			return fmt.Errorf("restricted token has unexpected information class %d: %d", field.class, value)
		}
	}
	return nil
}
