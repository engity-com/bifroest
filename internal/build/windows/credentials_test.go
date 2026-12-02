// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/engity-com/bifroest/internal/build/signing"
	"github.com/stretchr/testify/require"
)

func signingCIEvent(t *testing.T, head string) {
	t.Helper()
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	t.Setenv("GITHUB_REPOSITORY", "engity-com/bifroest")
	file := filepath.Join(t.TempDir(), "event.json")
	require.NoError(t, os.WriteFile(file, fmt.Appendf(nil,
		`{"pull_request":{"head":{"repo":{"full_name":%q}},"labels":[{"name":"ci:package-sign"}]}}`, head), 0600))
	t.Setenv("GITHUB_EVENT_PATH", file)
	t.Setenv("BIFROEST_AZURE_SIGNING_CLIENT_ID", "client-id")
	t.Setenv("BIFROEST_AZURE_SIGNING_TENANT_ID", "tenant-id")
}

func TestSigningOIDCAndCredentialCleanupWithoutAzure(t *testing.T) {
	signingCIEvent(t, "engity-com/bifroest")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "api://AzureADTokenExchange", r.URL.Query().Get("audience"))
		require.Equal(t, "Bearer github-request-token", r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"value":"short-lived-assertion"}`))
	}))
	defer server.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", server.URL+"?existing=kept")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "github-request-token")
	credentials, err := prepareCredentials(t.Context(), server.Client())
	require.NoError(t, err)
	defer credentials.cleanup()
	require.Contains(t, credentials.environment, "AZURE_CLIENT_ID=client-id")
	require.Contains(t, credentials.environment, "AZURE_TENANT_ID=tenant-id")
	require.Contains(t, credentials.excluded, "AzureCliCredential")
	require.NotContains(t, credentials.excluded, "WorkloadIdentityCredential")
	var tokenFile string
	for _, entry := range credentials.environment {
		if value, ok := strings.CutPrefix(entry, "AZURE_FEDERATED_TOKEN_FILE="); ok {
			tokenFile = value
		}
	}
	require.NotEmpty(t, tokenFile)
	token, err := os.ReadFile(tokenFile)
	require.NoError(t, err)
	require.Equal(t, "short-lived-assertion", string(token))
	credentials.cleanup()
	require.NoFileExists(t, tokenFile)
}

func TestSigningOIDCRejectsForkBeforeAnyRequest(t *testing.T) {
	signingCIEvent(t, "someone/fork")
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
	defer server.Close()
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", server.URL)
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "unused")
	_, err := prepareCredentials(t.Context(), server.Client())
	require.ErrorIs(t, err, signing.ErrNotAllowed)
	require.Zero(t, requests)
}

func TestSigningOIDCDoesNotLeakTokensOrFollowRedirects(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusTemporaryRedirect, http.StatusOK} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "https://must-not-be-contacted.invalid")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"secret":"never-print-this"}`))
			}))
			defer server.Close()
			_, err := githubOIDCToken(t.Context(), server.Client(), server.URL, "request-secret")
			require.Error(t, err)
			require.NotContains(t, err.Error(), "never-print-this")
			require.NotContains(t, err.Error(), "request-secret")
			require.NotContains(t, err.Error(), server.URL)
		})
	}
}

func TestSigningLocalCredentialsDoNotRequestOIDC(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	credentials, err := prepareCredentials(t.Context(), http.DefaultClient)
	require.NoError(t, err)
	defer credentials.cleanup()
	require.Empty(t, credentials.environment)
	require.Contains(t, credentials.excluded, "WorkloadIdentityCredential")
	require.NotContains(t, credentials.excluded, "AzureCliCredential")
}
