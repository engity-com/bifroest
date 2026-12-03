// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	"github.com/engity-com/bifroest/internal/build/signing"
)

type signingCredentials struct {
	environment []string
	excluded    []string
	cleanup     func()
}

// prepareCredentials does not log in globally or write an Azure CLI cache.
// In CI, the native signing SDK uses a short-lived GitHub OIDC token via its
// WorkloadIdentityCredential. Locally it uses the caller's existing Azure CLI.
func prepareCredentials(ctx context.Context, clientHTTP *http.Client) (signingCredentials, error) {
	result := signingCredentials{cleanup: func() {}, excluded: []string{
		"EnvironmentCredential", "ManagedIdentityCredential", "SharedTokenCacheCredential",
		"VisualStudioCredential", "VisualStudioCodeCredential", "AzurePowerShellCredential",
		"AzureDeveloperCliCredential", "InteractiveBrowserCredential",
	}}
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		result.excluded = append(result.excluded, "WorkloadIdentityCredential")
		return result, nil
	}
	if err := signing.ValidateCI(); err != nil {
		return result, err
	}
	client, tenant := os.Getenv("BIFROEST_AZURE_SIGNING_CLIENT_ID"), os.Getenv("BIFROEST_AZURE_SIGNING_TENANT_ID")
	endpoint, bearer := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if client == "" || tenant == "" || endpoint == "" || bearer == "" {
		return result, unavailable("Azure client/tenant or GitHub OIDC permission is unavailable")
	}
	token, err := githubOIDCToken(ctx, clientHTTP, endpoint, bearer)
	if err != nil {
		return result, err
	}
	directory, err := os.MkdirTemp("", "bifroest-signing-oidc-")
	if err != nil {
		return result, err
	}
	result.cleanup = func() { _ = os.RemoveAll(directory) }
	filename := filepath.Join(directory, "assertion.jwt")
	if err := os.WriteFile(filename, []byte(token), 0600); err != nil {
		result.cleanup()
		return result, err
	}
	result.environment = []string{"AZURE_CLIENT_ID=" + client, "AZURE_TENANT_ID=" + tenant, "AZURE_FEDERATED_TOKEN_FILE=" + filename}
	result.excluded = append(result.excluded, "AzureCliCredential")
	return result, nil
}

func githubOIDCToken(ctx context.Context, client *http.Client, endpoint, bearer string) (string, error) {
	address, err := url.Parse(endpoint)
	if err != nil || address.Scheme != "https" || address.Host == "" || address.User != nil {
		return "", fmt.Errorf("invalid HTTPS GitHub OIDC endpoint")
	}
	query := address.Query()
	query.Set("audience", "api://AzureADTokenExchange")
	address.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	transport := *client
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := transport.Do(request)
	if err != nil {
		// Do not include request URLs or response bodies containing credentials.
		return "", fmt.Errorf("GitHub OIDC request failed")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub OIDC request returned HTTP %d", response.StatusCode)
	}
	var data struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&data); err != nil || data.Value == "" {
		return "", fmt.Errorf("GitHub OIDC response has no usable token")
	}
	return data.Value, nil
}
