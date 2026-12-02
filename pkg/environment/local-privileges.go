package environment

import (
	"errors"
	"fmt"

	"github.com/engity-com/bifroest/pkg/configuration"
)

// The native implementation lives in local-privileges_windows.go. Keep the
// fail-closed sequencing independently testable without native token operations.
type localPrivilegeTokenOperations struct {
	restrict           func(uintptr) (uintptr, error)
	prepareDefaultDACL func(uintptr) error
	limitIntegrity     func(uintptr) error
	verify             func(source, restricted uintptr) error
	closeToken         func(uintptr) error
}

// localSessionPrivilegeToken borrows source. Full returns it unchanged; standard
// returns a separately owned token. No error ever returns a usable token.
func localSessionPrivilegeToken(source uintptr, level configuration.PrivilegeLevel, api localPrivilegeTokenOperations) (result uintptr, resultErr error) {
	if err := level.Validate(); err != nil {
		return 0, err
	}
	if source == 0 {
		return 0, fmt.Errorf("missing local account token")
	}
	if level == configuration.PrivilegeLevelFull {
		return source, nil
	}
	if api.restrict == nil || api.prepareDefaultDACL == nil || api.limitIntegrity == nil || api.verify == nil || api.closeToken == nil {
		return 0, fmt.Errorf("incomplete local privilege token operations")
	}
	restricted, err := api.restrict(source)
	defer func() {
		if resultErr != nil && restricted != 0 && restricted != source {
			resultErr = errors.Join(resultErr, api.closeToken(restricted))
		}
	}()
	if err != nil {
		return 0, fmt.Errorf("restrict local account token: %w", err)
	}
	if restricted == 0 || restricted == source {
		return 0, fmt.Errorf("restriction did not return a separate local account token")
	}
	if err := api.prepareDefaultDACL(restricted); err != nil {
		return 0, fmt.Errorf("prepare local account token default DACL: %w", err)
	}
	if err := api.limitIntegrity(restricted); err != nil {
		return 0, fmt.Errorf("limit local account token integrity: %w", err)
	}
	if err := api.verify(source, restricted); err != nil {
		return 0, fmt.Errorf("verify restricted local account token: %w", err)
	}
	return restricted, nil
}
