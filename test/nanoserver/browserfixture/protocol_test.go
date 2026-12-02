package browserfixture

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNativeProbeFramingPreservesWindowsPathsAndRejectsAmbiguity(t *testing.T) {
	want := Probe{Marker: "web-a", Session: "session", Connection: "connection", SID: "S-1-5-21-1", User: "alice", Profile: `C:\Users\alice`, PID: 123, Pty: true, Columns: 80, Rows: 25, Content: "web-owned"}
	encoded, err := Encode(want)
	require.NoError(t, err)
	got, err := Decode("cmd.exe banner\r\n"+encoded+"\r\nC:\\Users>", "web-a")
	require.NoError(t, err)
	require.Equal(t, want, got)
	_, err = Decode(encoded+encoded, "web-a")
	require.Error(t, err)
	_, err = Decode(encoded, "other")
	require.Error(t, err)
	_, err = Decode(strings.Replace(encoded, Prefix, Prefix+"=", 1), "web-a")
	require.Error(t, err)
}

func TestNativePrivilegeProbeRoundTrip(t *testing.T) {
	want := Probe{
		Marker: "privileges", SID: "S-1-5-21-1-2-3-1001",
		Privileges: &Privileges{
			Integrity: 0x2000, Groups: map[string]uint32{"S-1-5-32-544": 0x10},
			OnlyTraversePrivilege: true, PrivilegeCount: 1,
			ElevatedMetadata: true, ProtectedDenied: true,
			ProtectedReadError: `open C:\ProgramData\fixture with spaces\control.txt: Zugriff verweigert`,
			TokenOwnerSID:      "S-1-5-32-544", FileOwnerSID: "S-1-5-21-1-2-3-1001",
			ProcessOwners: []ProcessOwner{
				{Role: "probe", PID: 10, ParentPID: 11, Image: "probe.exe", OwnerSID: "S-1-5-21-1-2-3-1001"},
				{Role: "shell", PID: 11, ParentPID: 12, Image: "cmd.exe", OwnerSID: "S-1-5-32-544"},
			},
		},
	}
	encoded, err := Encode(want)
	require.NoError(t, err)
	got, err := Decode(encoded, "privileges")
	require.NoError(t, err)
	require.Equal(t, want, got, "token identity/metadata, token default owner, and actual object owners must remain distinct")
}
