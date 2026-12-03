// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPaidSigningPolicy(t *testing.T) {
	repo := "engity-com/bifroest"
	pr := func(head string, draft bool, labels ...string) []byte {
		labelObjects := []map[string]string{}
		for _, label := range labels {
			labelObjects = append(labelObjects, map[string]string{"name": label})
		}
		raw, err := json.Marshal(map[string]any{"pull_request": map[string]any{
			"draft": draft, "labels": labelObjects,
			"head": map[string]any{"repo": map[string]string{"full_name": head}},
		}})
		require.NoError(t, err)
		return raw
	}
	require.NoError(t, Allowed("pull_request", repo, pr(repo, false, Label)))
	require.ErrorIs(t, Allowed("pull_request", repo, pr(repo, false)), ErrNotAllowed)
	require.ErrorIs(t, Allowed("pull_request", repo, pr(repo, false, "ci:msi-sign")), ErrNotAllowed)
	require.ErrorIs(t, Allowed("pull_request", repo, pr("someone/fork", false, Label)), ErrNotAllowed)
	require.ErrorIs(t, Allowed("pull_request", repo, pr(repo, true, Label)), ErrNotAllowed)
	require.ErrorIs(t, Allowed("pull_request_target", repo, pr(repo, false, Label)), ErrNotAllowed)
	require.ErrorIs(t, Allowed("push", repo, []byte(`{}`)), ErrNotAllowed)
	require.NoError(t, Allowed("release", repo, []byte(`{"action":"published","release":{"tag_name":"v1.2.3","draft":false}}`)))
	require.ErrorIs(t, Allowed("release", repo, []byte(`{"action":"created","release":{"tag_name":"v1.2.3","draft":false}}`)), ErrNotAllowed)
	require.ErrorIs(t, Allowed("release", repo, []byte(`{"action":"published","release":{"tag_name":"v1.2.3","draft":true}}`)), ErrNotAllowed)
	require.ErrorIs(t, Allowed("release", repo, []byte(`{"action":"published","release":{"tag_name":"main"}}`)), ErrNotAllowed)
	require.NoError(t, Allowed("workflow_dispatch", repo, []byte(`{"inputs":{"version":"v1.2.3"}}`)))
	require.ErrorIs(t, Allowed("workflow_dispatch", repo, []byte(`{"inputs":{"version":"main"}}`)), ErrNotAllowed)
}

func TestCIRequestIsEvaluatedFromEventNotCredentialAvailability(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "engity-com/bifroest")
	t.Setenv("GITHUB_EVENT_NAME", "pull_request")
	file := filepath.Join(t.TempDir(), "event.json")
	t.Setenv("GITHUB_EVENT_PATH", file)
	for _, test := range []struct {
		event string
		want  bool
	}{
		{`{"pull_request":{"head":{"repo":{"full_name":"engity-com/bifroest"}},"labels":[{"name":"ci:package-sign"}]}}`, true},
		{`{"pull_request":{"head":{"repo":{"full_name":"engity-com/bifroest"}},"labels":[]}}`, false},
		{`{"pull_request":{"head":{"repo":{"full_name":"someone/fork"}},"labels":[{"name":"ci:package-sign"}]}}`, false},
		{`{"pull_request":{"draft":true,"head":{"repo":{"full_name":"engity-com/bifroest"}},"labels":[{"name":"ci:package-sign"}]}}`, false},
	} {
		require.NoError(t, os.WriteFile(file, []byte(test.event), 0600))
		actual, err := CIRequest()
		require.NoError(t, err)
		require.Equal(t, test.want, actual)
	}
	require.NoError(t, os.WriteFile(file, []byte("{broken"), 0600))
	_, err := CIRequest()
	require.Error(t, err)
}
