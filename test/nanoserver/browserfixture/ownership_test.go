package browserfixture

import (
	"testing"

	"github.com/stretchr/testify/require"
)

const ownershipTestUser = "S-1-5-21-1-2-3-1001"

func ownershipTestObservation(pty bool) Privileges {
	result := Privileges{
		TokenOwnerSID: ownershipTestUser,
		FileOwnerSID:  ownershipTestUser,
		ProcessOwners: []ProcessOwner{
			{Role: "probe", PID: 10, ParentPID: 11, Image: "probe.exe", OwnerSID: ownershipTestUser},
			{Role: "shell", PID: 11, ParentPID: 12, Image: "cmd.exe", OwnerSID: ownershipTestUser},
		},
	}
	if pty {
		result.ProcessOwners = append(result.ProcessOwners,
			ProcessOwner{Role: "relay", PID: 12, ParentPID: 13, Image: "bifroest.exe", OwnerSID: ownershipTestUser})
	}
	return result
}

func TestPrivilegeOwnersAcceptUserAndPreserveFullDefaults(t *testing.T) {
	for _, pty := range []bool{false, true} {
		observed := ownershipTestObservation(pty)
		require.NoError(t, observed.ValidateOwners(ownershipTestUser, 10, pty, false))
		require.NoError(t, observed.ValidateOwners(ownershipTestUser, 10, pty, true))
		observed.ProcessOwners[1].Image = "CMD.EXE"
		require.NoError(t, observed.ValidateOwners(ownershipTestUser, 10, pty, false))

		// Different observed owners must not be copied from TokenUser/TokenOwner
		// or normalized by the test. The full administrator fixture permits both.
		observed.TokenOwnerSID = administratorsSID
		observed.ProcessOwners[1].OwnerSID = administratorsSID
		require.NoError(t, observed.ValidateOwners(ownershipTestUser, 10, pty, true))
		require.ErrorContains(t, observed.ValidateOwners(ownershipTestUser, 10, pty, false), "token default owner")
		observed.FileOwnerSID = administratorsSID
		for i := range observed.ProcessOwners {
			observed.ProcessOwners[i].OwnerSID = administratorsSID
		}
		require.NoError(t, observed.ValidateOwners(ownershipTestUser, 10, pty, true))
	}
}

func TestPrivilegeOwnersRejectMissingWrongAndUnrelatedOwners(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*Privileges)
		want   string
	}{
		{"missing token owner", func(p *Privileges) { p.TokenOwnerSID = "" }, "token default owner"},
		{"admin token owner", func(p *Privileges) { p.TokenOwnerSID = administratorsSID }, "token default owner"},
		{"missing file owner", func(p *Privileges) { p.FileOwnerSID = "" }, "new file owner"},
		{"admin file owner", func(p *Privileges) { p.FileOwnerSID = administratorsSID }, "new file owner"},
		{"admin probe owner", func(p *Privileges) { p.ProcessOwners[0].OwnerSID = administratorsSID }, "probe process object owner"},
		{"admin shell owner", func(p *Privileges) { p.ProcessOwners[1].OwnerSID = administratorsSID }, "shell process object owner"},
		{"admin relay owner", func(p *Privileges) { p.ProcessOwners[2].OwnerSID = administratorsSID }, "relay process object owner"},
		{"missing shell owner", func(p *Privileges) { p.ProcessOwners[1].OwnerSID = "" }, "shell process object owner"},
		{"system probe owner", func(p *Privileges) { p.ProcessOwners[0].OwnerSID = "S-1-5-18" }, "probe process object owner"},
		{"unrelated file owner", func(p *Privileges) { p.FileOwnerSID = "S-1-5-21-1-2-3-1002" }, "new file owner"},
	} {
		t.Run(test.name, func(t *testing.T) {
			observed := ownershipTestObservation(true)
			test.change(&observed)
			require.ErrorContains(t, observed.ValidateOwners(ownershipTestUser, 10, true, false), test.want)
		})
	}
	observed := ownershipTestObservation(false)
	observed.TokenOwnerSID = "S-1-5-18"
	require.Error(t, observed.ValidateOwners(ownershipTestUser, 10, false, true), "full must not silently accept the service's SYSTEM token")
}

func TestPrivilegeOwnersRejectIncompleteOrWrongProcessChains(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*Privileges)
		want   string
	}{
		{"missing observations", func(p *Privileges) { p.ProcessOwners = nil }, "expected 3"},
		{"missing relay", func(p *Privileges) { p.ProcessOwners = p.ProcessOwners[:2] }, "expected 3"},
		{"missing shell", func(p *Privileges) { p.ProcessOwners = append(p.ProcessOwners[:1], p.ProcessOwners[2]) }, "expected 3"},
		{"wrong role", func(p *Privileges) { p.ProcessOwners[1].Role = "relay" }, "unexpected process owner observation"},
		{"wrong image", func(p *Privileges) { p.ProcessOwners[1].Image = "other.exe" }, "unexpected process owner observation"},
		{"wrong current PID", func(p *Privileges) { p.ProcessOwners[0].PID = 20 }, "does not describe probe"},
		{"zero PID", func(p *Privileges) { p.ProcessOwners[0].PID = 0 }, "invalid or duplicate"},
		{"duplicate PID", func(p *Privileges) { p.ProcessOwners[1].PID = 10 }, "invalid or duplicate"},
		{"missing parent", func(p *Privileges) { p.ProcessOwners[1].ParentPID = 0 }, "invalid or duplicate"},
		{"self parent", func(p *Privileges) { p.ProcessOwners[1].ParentPID = 11 }, "invalid or duplicate"},
		{"wrong parent", func(p *Privileges) { p.ProcessOwners[0].ParentPID = 21 }, "not the previous process's parent"},
		{"cycle", func(p *Privileges) { p.ProcessOwners[2].ParentPID = 10 }, "cyclic"},
	} {
		t.Run(test.name, func(t *testing.T) {
			observed := ownershipTestObservation(true)
			test.change(&observed)
			require.ErrorContains(t, observed.ValidateOwners(ownershipTestUser, 10, true, false), test.want)
		})
	}
	observed := ownershipTestObservation(true)
	require.Error(t, observed.ValidateOwners(ownershipTestUser, 10, false, false), "non-PTY must not accidentally accept a different process chain")
	require.Error(t, observed.ValidateOwners(ownershipTestUser, 0, true, false))
	require.Error(t, observed.ValidateOwners(ownershipTestUser, -1, true, false))
}

func TestPrivilegeOwnerValidation(t *testing.T) {
	require.NoError(t, ValidateOwner(ownershipTestUser, ownershipTestUser, false))
	require.NoError(t, ValidateOwner(ownershipTestUser, ownershipTestUser, true))
	require.NoError(t, ValidateOwner(administratorsSID, ownershipTestUser, true))
	require.Error(t, ValidateOwner(administratorsSID, ownershipTestUser, false))
	for _, owner := range []string{"", "S-1-5-18", "S-1-5-21-1-2-3-1002"} {
		for _, full := range []bool{false, true} {
			require.Error(t, ValidateOwner(owner, ownershipTestUser, full))
		}
	}
	require.Error(t, ValidateOwner("", "", false))
	require.Error(t, ValidateOwner(administratorsSID, administratorsSID, true))
}
