package browserfixture

import (
	"errors"
	"fmt"
	"os"

	"github.com/pkg/sftp"
)

// ValidateSFTPDenial checks the native security boundary, not just an error code.
// pkg/sftp v1.13.13 maps Win32 ERROR_ACCESS_DENIED to SSH_FX_FAILURE instead of
// SSH_FX_PERMISSION_DENIED. Accept that known mapping only when the wire message
// exactly matches the independently confirmed native access denial for the same
// control file. Never accept arbitrary failures, missing files or broken paths.
func (this Privileges) ValidateSFTPDenial(err error) error {
	if !this.ProtectedDenied || this.ProtectedReadable {
		return fmt.Errorf("missing independent native access-denied observation")
	}
	if err == nil {
		return fmt.Errorf("SFTP unexpectedly opened the protected control file")
	}
	if errors.Is(err, os.ErrPermission) {
		return nil
	}
	var status *sftp.StatusError
	if errors.As(err, &status) {
		if status.FxCode() == sftp.ErrSSHFxPermissionDenied {
			return nil
		}
		if status.FxCode() == sftp.ErrSSHFxFailure && this.ProtectedReadError != "" &&
			status.Error() == fmt.Sprintf("sftp: %q (SSH_FX_FAILURE)", this.ProtectedReadError) {
			return nil
		}
	}
	return fmt.Errorf("SFTP did not report the confirmed native access denial: %w", err)
}
