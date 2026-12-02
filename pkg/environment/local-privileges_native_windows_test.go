//go:build windows && nanoserver_integration

package environment

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestLocalStandardTokenDefaultDACLIntegration(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_SERVERCORE_IN_CONTAINER") != "1" {
		t.Skip("only run in the disposable Server Core integration container")
	}
	marker, err := os.ReadFile(serverCoreContainerMarker)
	require.NoError(t, err)
	require.Equal(t, "bifroest-servercore-integration", strings.TrimSpace(string(marker)))
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	require.Equal(t, "S-1-5-93-2-1", self.User.Sid.String(), "requires ContainerAdministrator, never a host account")
	// GetCurrentProcessToken is a query-only pseudo-handle. DuplicateTokenEx
	// needs a real handle opened with TOKEN_DUPLICATE.
	var process windows.Token
	require.NoError(t, windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &process))
	defer func() { require.NoError(t, process.Close()) }()

	daclString := func(acl *windows.ACL) string {
		t.Helper()
		descriptor, err := windows.NewSecurityDescriptor()
		require.NoError(t, err)
		require.NoError(t, descriptor.SetDACL(acl, true, false))
		return descriptor.String()
	}
	user := self.User.Sid.String()
	for _, test := range []struct{ name, dacl string }{
		{"admin defaults", "D:(A;;GA;;;BA)(A;;GA;;;SY)"},
		{"account already present", fmt.Sprintf("D:(A;;GA;;;%s)(A;;GA;;;SY)", user)},
		{"preserve deny", fmt.Sprintf("D:(D;;GW;;;%s)(A;;GA;;;BA)(A;;GA;;;SY)", user)},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Only duplicate/restrict this disposable container's own token.
			var source windows.Token
			require.NoError(t, windows.DuplicateTokenEx(process, windows.MAXIMUM_ALLOWED,
				nil, windows.SecurityImpersonation, windows.TokenPrimary, &source))
			defer func() { require.NoError(t, source.Close()) }()
			descriptor, err := windows.SecurityDescriptorFromString(test.dacl)
			require.NoError(t, err)
			acl, _, err := descriptor.DACL()
			require.NoError(t, err)
			info := localWindowsTokenDefaultDACL{ACL: acl}
			require.NoError(t, windows.SetTokenInformation(source, windows.TokenDefaultDacl,
				(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))))
			before, err := localWindowsDefaultDACL(source)
			require.NoError(t, err)
			beforeString := daclString(before)

			value, err := restrictLocalWindowsToken(uintptr(source))
			require.NoError(t, err)
			restricted := windows.Token(value)
			defer func() { require.NoError(t, restricted.Close()) }()
			unprepared, err := localWindowsDefaultDACL(restricted)
			require.NoError(t, err)
			require.Equal(t, beforeString, daclString(unprepared), "restriction alone retains the administrative default DACL")
			require.NoError(t, prepareLocalWindowsTokenDefaultDACL(value))
			prepared, err := localWindowsDefaultDACL(restricted)
			require.NoError(t, err)
			after := daclString(prepared)
			t.Logf("default DACL: original=%s prepared=%s", beforeString, after)
			require.Contains(t, after, "(A;;GA;;;"+user+")")
			require.Contains(t, after, "(A;;GA;;;SY)")
			require.NotContains(t, after, ";;;WD)", "never grant Everyone")
			if test.name == "preserve deny" {
				require.Contains(t, after, "(D;;GW;;;"+user+")")
			}
			unchanged, err := localWindowsDefaultDACL(source)
			require.NoError(t, err)
			require.Equal(t, beforeString, daclString(unchanged), "never modify the source/profile token")
		})
	}
}
