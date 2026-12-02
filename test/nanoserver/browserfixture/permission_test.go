package browserfixture

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
)

type deniedSFTPReader struct{ err error }

func (this deniedSFTPReader) Fileread(*sftp.Request) (io.ReaderAt, error) {
	return nil, this.err
}

// Exercise the real library's wire encoding/decoding without filesystem or
// Windows API operations. In particular StatusError's message is unexported.
func nativeSFTPTestError(t *testing.T, failure error) error {
	t.Helper()
	serverSide, clientSide := net.Pipe()
	require.NoError(t, serverSide.SetDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, clientSide.SetDeadline(time.Now().Add(5*time.Second)))
	server := sftp.NewRequestServer(serverSide, sftp.Handlers{FileGet: deniedSFTPReader{failure}})
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	t.Cleanup(func() {
		_ = clientSide.Close()
		_ = server.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
				t.Errorf("test SFTP server failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("test SFTP server did not stop")
		}
	})
	client, err := sftp.NewClientPipe(clientSide, clientSide)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	file, err := client.Open("/control")
	require.Nil(t, file)
	require.Error(t, err)
	return err
}

func TestNativeSFTPDenialRequiresExactIndependentEvidence(t *testing.T) {
	for _, nativeError := range []string{
		`open C:\ProgramData\fixture with spaces\control.txt: Access is denied.`,
		`open C:\ProgramData\fixture with spaces\control.txt: Zugriff verweigert`,
	} {
		t.Run(nativeError, func(t *testing.T) {
			proof := Privileges{ProtectedDenied: true, ProtectedReadError: nativeError}
			mapped := nativeSFTPTestError(t, errors.New(nativeError))
			var status *sftp.StatusError
			require.ErrorAs(t, mapped, &status)
			require.Equal(t, sftp.ErrSSHFxFailure, status.FxCode())
			require.NoError(t, proof.ValidateSFTPDenial(mapped))
			require.NoError(t, proof.ValidateSFTPDenial(fmt.Errorf("wrapped: %w", mapped)))
			require.Error(t, proof.ValidateSFTPDenial(nil), "a successful open is never a denial")
			require.Error(t, (Privileges{}).ValidateSFTPDenial(mapped), "wire text alone is not native evidence")
			readable := proof
			readable.ProtectedReadable = true
			require.Error(t, readable.ValidateSFTPDenial(mapped))
			noMessage := proof
			noMessage.ProtectedReadError = ""
			require.Error(t, noMessage.ValidateSFTPDenial(mapped))

			for _, failure := range []error{
				errors.New("unrelated server failure"),
				errors.New(nativeError + " extra"),
				errors.New("open D:/fixture/control.txt: Access is denied."),
				sftp.ErrSSHFxNoSuchFile,
				sftp.ErrSSHFxFailure,
			} {
				require.Error(t, proof.ValidateSFTPDenial(nativeSFTPTestError(t, failure)), "must not accept %v", failure)
			}
			require.NoError(t, proof.ValidateSFTPDenial(os.ErrPermission))
			require.NoError(t, proof.ValidateSFTPDenial(nativeSFTPTestError(t, sftp.ErrSSHFxPermissionDenied)))
		})
	}
}
