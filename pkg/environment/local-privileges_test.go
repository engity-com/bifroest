package environment

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/configuration"
)

func TestLocalSessionPrivilegeTokenFullBorrowsSource(t *testing.T) {
	// Full does not invoke any restriction API and does not create/grant rights.
	token, err := localSessionPrivilegeToken(11, configuration.PrivilegeLevelFull, localPrivilegeTokenOperations{})
	require.NoError(t, err)
	require.Equal(t, uintptr(11), token)
}

func TestLocalSessionPrivilegeTokenStandard(t *testing.T) {
	var calls []string
	token, err := localSessionPrivilegeToken(11, configuration.PrivilegeLevelStandard, localPrivilegeTokenOperations{
		restrict: func(source uintptr) (uintptr, error) {
			require.Equal(t, uintptr(11), source)
			calls = append(calls, "restrict")
			return 22, nil
		},
		prepareDefaultDACL: func(token uintptr) error {
			require.Equal(t, uintptr(22), token)
			calls = append(calls, "dacl")
			return nil
		},
		limitIntegrity: func(token uintptr) error {
			require.Equal(t, uintptr(22), token)
			calls = append(calls, "integrity")
			return nil
		},
		verify: func(source, token uintptr) error {
			require.Equal(t, uintptr(11), source)
			require.Equal(t, uintptr(22), token)
			calls = append(calls, "verify")
			return nil
		},
		closeToken: func(uintptr) error {
			t.Fatal("successful token belongs to the caller")
			return nil
		},
	})
	require.NoError(t, err)
	require.Equal(t, uintptr(22), token)
	require.Equal(t, []string{"restrict", "dacl", "integrity", "verify"}, calls)
}

func TestLocalSessionPrivilegeTokenFailsClosed(t *testing.T) {
	failure := errors.New("injected token failure")
	closeFailure := errors.New("injected close failure")
	for _, test := range []struct {
		name         string
		result       uintptr
		restrictErr  error
		daclErr      error
		integrityErr error
		verifyErr    error
		closeErr     error
		calls        []string
	}{
		{name: "restriction", restrictErr: failure, calls: []string{"restrict"}},
		{name: "partial restriction", result: 22, restrictErr: failure, calls: []string{"restrict", "close"}},
		{name: "missing token", calls: []string{"restrict"}},
		{name: "source reused", result: 11, calls: []string{"restrict"}},
		{name: "source reused on failure", result: 11, restrictErr: failure, calls: []string{"restrict"}},
		{name: "default DACL", result: 22, daclErr: failure, calls: []string{"restrict", "dacl", "close"}},
		{name: "integrity", result: 22, integrityErr: failure, calls: []string{"restrict", "dacl", "integrity", "close"}},
		{name: "verification", result: 22, verifyErr: failure, calls: []string{"restrict", "dacl", "integrity", "verify", "close"}},
		{name: "cleanup failure", result: 22, verifyErr: failure, closeErr: closeFailure, calls: []string{"restrict", "dacl", "integrity", "verify", "close"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls []string
			token, err := localSessionPrivilegeToken(11, configuration.PrivilegeLevelStandard, localPrivilegeTokenOperations{
				restrict: func(uintptr) (uintptr, error) {
					calls = append(calls, "restrict")
					return test.result, test.restrictErr
				},
				prepareDefaultDACL: func(uintptr) error {
					calls = append(calls, "dacl")
					return test.daclErr
				},
				limitIntegrity: func(uintptr) error {
					calls = append(calls, "integrity")
					return test.integrityErr
				},
				verify: func(uintptr, uintptr) error {
					calls = append(calls, "verify")
					return test.verifyErr
				},
				closeToken: func(value uintptr) error {
					require.Equal(t, uintptr(22), value, "never close the borrowed profile token")
					calls = append(calls, "close")
					return test.closeErr
				},
			})
			require.Error(t, err)
			require.Zero(t, token, "never return the full source as fallback")
			require.Equal(t, test.calls, calls)
			if test.restrictErr != nil || test.daclErr != nil || test.integrityErr != nil || test.verifyErr != nil {
				require.ErrorIs(t, err, failure)
			}
			if test.closeErr != nil {
				require.ErrorIs(t, err, closeFailure)
			}
		})
	}
}

func TestLocalSessionPrivilegeTokenRejectsInvalidInputs(t *testing.T) {
	for _, level := range []configuration.PrivilegeLevel{configuration.PrivilegeLevelStandard, configuration.PrivilegeLevelFull, 255} {
		token, err := localSessionPrivilegeToken(0, level, localPrivilegeTokenOperations{})
		require.Error(t, err)
		require.Zero(t, token)
	}
	token, err := localSessionPrivilegeToken(11, configuration.PrivilegeLevel(255), localPrivilegeTokenOperations{})
	require.Error(t, err)
	require.Zero(t, token)

	operations := localPrivilegeTokenOperations{
		restrict:           func(uintptr) (uintptr, error) { t.Fatal("incomplete API must not be used"); return 0, nil },
		prepareDefaultDACL: func(uintptr) error { t.Fatal("incomplete API must not be used"); return nil },
		limitIntegrity:     func(uintptr) error { t.Fatal("incomplete API must not be used"); return nil },
		verify:             func(uintptr, uintptr) error { t.Fatal("incomplete API must not be used"); return nil },
		closeToken:         func(uintptr) error { t.Fatal("incomplete API must not be used"); return nil },
	}
	for index := range 5 {
		api := operations
		switch index {
		case 0:
			api.restrict = nil
		case 1:
			api.prepareDefaultDACL = nil
		case 2:
			api.limitIntegrity = nil
		case 3:
			api.verify = nil
		case 4:
			api.closeToken = nil
		}
		token, err := localSessionPrivilegeToken(11, configuration.PrivilegeLevelStandard, api)
		require.Error(t, err)
		require.Zero(t, token)
	}
}
