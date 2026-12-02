package browserfixture

import (
	"fmt"
	"strings"
)

const administratorsSID = "S-1-5-32-544"

// ValidateOwner checks this fixture's expectation, not a general Windows
// ownership policy. Full preserves Windows defaults for an administrator;
// restricted sessions must use the account SID, never a privileged group.
func ValidateOwner(ownerSID, userSID string, full bool) error {
	if userSID == "" || userSID == administratorsSID {
		return fmt.Errorf("missing or invalid fixture user SID")
	}
	if ownerSID == userSID || full && ownerSID == administratorsSID {
		return nil
	}
	return fmt.Errorf("unexpected owner SID %q for fixture user %q (full=%t)", ownerSID, userSID, full)
}

// ValidateOwners keeps TokenOwner, fresh-file ownership and actual process
// object ownership independent. Missing observations or an incomplete process
// chain must fail the E2E instead of silently reducing its coverage.
func (this Privileges) ValidateOwners(userSID string, probePID int, pty, full bool) error {
	if err := ValidateOwner(this.TokenOwnerSID, userSID, full); err != nil {
		return fmt.Errorf("token default owner: %w", err)
	}
	if err := ValidateOwner(this.FileOwnerSID, userSID, full); err != nil {
		return fmt.Errorf("new file owner: %w", err)
	}
	expected := []struct{ role, image string }{
		{"probe", "probe.exe"},
		{"shell", "cmd.exe"},
	}
	if pty {
		expected = append(expected, struct{ role, image string }{"relay", "bifroest.exe"})
	}
	if len(this.ProcessOwners) != len(expected) {
		return fmt.Errorf("expected %d process owner observations, got %d", len(expected), len(this.ProcessOwners))
	}
	seen := make(map[uint32]bool)
	for i, process := range this.ProcessOwners {
		if process.Role != expected[i].role || !strings.EqualFold(process.Image, expected[i].image) {
			return fmt.Errorf("unexpected process owner observation %d: role=%q image=%q", i, process.Role, process.Image)
		}
		if process.PID == 0 || seen[process.PID] || process.ParentPID == 0 || process.ParentPID == process.PID {
			return fmt.Errorf("invalid or duplicate process owner PID %d", process.PID)
		}
		seen[process.PID] = true
		if seen[process.ParentPID] {
			return fmt.Errorf("cyclic process owner parent link at PID %d", process.PID)
		}
		if i == 0 && (probePID <= 0 || uint64(process.PID) != uint64(probePID)) {
			return fmt.Errorf("process owner observation does not describe probe PID %d", probePID)
		}
		if i > 0 && this.ProcessOwners[i-1].ParentPID != process.PID {
			return fmt.Errorf("process owner observation %d is not the previous process's parent", i)
		}
		if err := ValidateOwner(process.OwnerSID, userSID, full); err != nil {
			return fmt.Errorf("%s process object owner: %w", process.Role, err)
		}
	}
	return nil
}
