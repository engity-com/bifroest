// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWixUIExtensionCache(t *testing.T) {
	executable, err := os.Executable()
	require.NoError(t, err)
	for _, test := range []struct {
		name, stdout, stderr string
		exit                 int
		cached               bool
		errorContains        string
	}{
		{name: "cold cache", exit: 2},
		{name: "empty successful list"},
		{name: "pinned extension", stdout: "WixToolset.UI.wixext 5.0.2\r\n", cached: true},
		{name: "other version", stdout: "WixToolset.UI.wixext 5.0.1\r\n"},
		{name: "damaged extension", stdout: "WixToolset.UI.wixext 5.0.2 (damaged)\r\n"},
		{name: "other extension", stdout: "WixToolset.Util.wixext 5.0.2\r\n"},
		{name: "other failure", exit: 1, errorContains: "exit status 1"},
		{name: "stdout diagnostic", exit: 2, stdout: "WIX0002: cache is inaccessible", errorContains: "cache is inaccessible"},
		{name: "stderr diagnostic", exit: 2, stderr: "WIX0002: cache is inaccessible", errorContains: "cache is inaccessible"},
		{name: "failed list with matching output", exit: 2, stdout: "WixToolset.UI.wixext 5.0.2\r\n", errorContains: "exit status 2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			// Exercise real process exit statuses on every host without installing
			// WiX, compiling an MSI, signing or touching the user's extension cache.
			cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestWixExtensionListProcess$")
			cmd.Env = append(os.Environ(),
				"BIFROEST_TEST_WIX_LIST_EXIT="+strconv.Itoa(test.exit),
				"BIFROEST_TEST_WIX_LIST_STDOUT="+test.stdout,
				"BIFROEST_TEST_WIX_LIST_STDERR="+test.stderr,
			)
			output, runErr := cmd.CombinedOutput()
			if test.exit == 0 {
				require.NoError(t, runErr, string(output))
			} else {
				var exit *exec.ExitError
				require.ErrorAs(t, runErr, &exit)
				require.Equal(t, test.exit, exit.ExitCode())
			}
			cached, err := wixUIExtensionCached("5.0.2", output, runErr)
			require.Equal(t, test.cached, cached)
			if test.errorContains == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, test.errorContains)
				require.ErrorIs(t, err, runErr)
				require.False(t, errors.Is(err, ErrUnavailable))
			}
		})
	}
}

func TestWixUIExtensionCachePreservesExecutionErrors(t *testing.T) {
	for _, cause := range []error{context.Canceled, &exec.Error{Name: "wix", Err: exec.ErrNotFound}} {
		cached, err := wixUIExtensionCached("5.0.2", nil, cause)
		require.False(t, cached)
		require.ErrorIs(t, err, cause)
		require.False(t, errors.Is(err, ErrUnavailable))
	}
}

func TestWixExtensionListProcess(t *testing.T) {
	value := os.Getenv("BIFROEST_TEST_WIX_LIST_EXIT")
	if value == "" {
		t.Skip("subprocess fixture for WiX extension-list exit statuses")
	}
	code, err := strconv.Atoi(value)
	if err != nil {
		os.Exit(99)
	}
	fmt.Fprint(os.Stdout, os.Getenv("BIFROEST_TEST_WIX_LIST_STDOUT"))
	fmt.Fprint(os.Stderr, os.Getenv("BIFROEST_TEST_WIX_LIST_STDERR"))
	os.Exit(code)
}
