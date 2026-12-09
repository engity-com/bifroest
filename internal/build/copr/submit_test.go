package copr

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

const testWebhook = "https://copr.fedorainfracloud.org/webhooks/custom/275032/12345678-1234-1234-1234-123456789abc/bifroest/"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fixture struct {
	t          *testing.T
	payload    Payload
	manifest   map[string]any
	checksums  *string
	postStatus int
	postBody   string
	postError  error
	requests   []string
	posts      int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	p := Payload{SchemaVersion: 1, Tag: "v1.2.3", Revision: strings.Repeat("a", 40), SourceSHA256: strings.Repeat("b", 64)}
	return &fixture{t: t, payload: p, postStatus: http.StatusOK, postBody: "11459616\n", manifest: map[string]any{
		"schemaVersion": 2, "project": project, "version": p.Tag, "revision": p.Revision,
		"manifestAsset": manifestAsset, "checksumAsset": checksumAsset,
		"sourceWithWebUIBundle": sourcebundle.WebUIArchiveFilename,
		"assets": []any{map[string]any{"name": sourcebundle.WebUIArchiveFilename,
			"digest": "sha256:" + p.SourceSHA256, "mediaType": "application/tar+zstd"}},
	}}
}

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}

func (f *fixture) client() Client {
	return Client{HTTP: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		f.requests = append(f.requests, request.Method+" "+request.URL.String())
		require.Empty(f.t, request.Header.Get("Authorization"), "never forward a GitHub token")
		if request.Method == http.MethodPost {
			f.posts++
			require.Equal(f.t, testWebhook, request.URL.String())
			require.Nil(f.t, request.GetBody, "the POST body must not be replayable")
			require.Equal(f.t, "application/json", request.Header.Get("Content-Type"))
			raw, err := io.ReadAll(request.Body)
			require.NoError(f.t, err)
			var payload Payload
			require.NoError(f.t, json.Unmarshal(raw, &payload))
			require.Equal(f.t, f.payload, payload)
			if f.postError != nil {
				return nil, f.postError
			}
			result := response(f.postStatus, f.postBody)
			result.Header.Set("Location", "https://untrusted.invalid/"+testWebhook)
			return result, nil
		}
		require.Equal(f.t, http.MethodGet, request.Method)
		require.Equal(f.t, "https", request.URL.Scheme)
		raw, err := json.Marshal(f.manifest)
		require.NoError(f.t, err)
		if strings.HasSuffix(request.URL.Path, "/"+manifestAsset) {
			return response(http.StatusOK, string(raw)), nil
		}
		require.True(f.t, strings.HasSuffix(request.URL.Path, "/"+checksumAsset))
		if f.checksums != nil {
			return response(http.StatusOK, *f.checksums), nil
		}
		return response(http.StatusOK, fmt.Sprintf("%x  %s\n%s  %s\n",
			sha256.Sum256(raw), manifestAsset, f.payload.SourceSHA256, sourcebundle.WebUIArchiveFilename)), nil
	})}}
}

func TestPayloadRequiresPinnedReleaseIdentity(t *testing.T) {
	p := newFixture(t).payload
	require.NoError(t, p.Validate())
	for _, tag := range []string{"v0.0.0", "v1.2.3-alpha1", "v1.2.3-beta12"} {
		value := p
		value.Tag = tag
		require.NoError(t, value.Validate())
	}
	for _, tag := range []string{"", "main", "latest", "1.2.3", "v01.2.3", "../v1.2.3", "v1.2.3;exit", "v1.2.3\n"} {
		value := p
		value.Tag = tag
		require.Error(t, value.Validate())
	}
	for _, invalid := range []Payload{
		{SchemaVersion: 2, Tag: p.Tag, Revision: p.Revision, SourceSHA256: p.SourceSHA256},
		{SchemaVersion: 1, Tag: p.Tag, Revision: strings.Repeat("A", 40), SourceSHA256: p.SourceSHA256},
		{SchemaVersion: 1, Tag: p.Tag, Revision: p.Revision, SourceSHA256: strings.Repeat("B", 64)},
		{SchemaVersion: 1, Tag: p.Tag, Revision: p.Revision},
	} {
		require.Error(t, invalid.Validate())
	}
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	require.JSONEq(t, `{"schemaVersion":1,"tag":"v1.2.3","revision":"`+p.Revision+`","sourceSHA256":"`+p.SourceSHA256+`"}`, string(raw))
}

func TestVerifyChecksOnlyPublishedMetadataWithoutPosting(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "must-not-be-sent")
	t.Setenv("GH_TOKEN", "must-not-be-sent")
	f := newFixture(t)
	require.NoError(t, f.client().Verify(t.Context(), f.payload))
	require.Equal(t, []string{
		"GET https://github.com/" + project + "/releases/download/v1.2.3/" + manifestAsset,
		"GET https://github.com/" + project + "/releases/download/v1.2.3/" + checksumAsset,
	}, f.requests)
	require.Zero(t, f.posts)
}

func TestVerifyRejectsWrongReleaseBeforePosting(t *testing.T) {
	for key, value := range map[string]any{
		"schemaVersion": true, "project": "other/project", "version": "v9.9.9",
		"revision": strings.Repeat("d", 40), "checksumAsset": "foreign.txt",
		"sourceWithWebUIBundle": "../archive.tzst", "assets": []any{},
	} {
		t.Run(key, func(t *testing.T) {
			f := newFixture(t)
			f.manifest[key] = value
			_, err := f.client().Submit(t.Context(), f.payload, testWebhook)
			require.Error(t, err)
			require.Zero(t, f.posts)
		})
	}
	for _, mutate := range []func(*fixture){
		func(f *fixture) {
			f.manifest["assets"] = append(f.manifest["assets"].([]any), f.manifest["assets"].([]any)[0])
		},
		func(f *fixture) {
			f.manifest["assets"].([]any)[0].(map[string]any)["digest"] = "sha256:" + strings.Repeat("d", 64)
		},
		func(f *fixture) { f.manifest["assets"].([]any)[0].(map[string]any)["mediaType"] = "application/zip" },
		func(f *fixture) { f.manifest["assets"] = append(f.manifest["assets"].([]any), nil) },
	} {
		f := newFixture(t)
		mutate(f)
		require.Error(t, f.client().Verify(t.Context(), f.payload))
	}
	f := newFixture(t)
	invalid := f.payload.SourceSHA256 + "  " + sourcebundle.WebUIArchiveFilename + "\n"
	f.checksums = &invalid // Missing manifest checksum must also fail.
	_, err := f.client().Submit(t.Context(), f.payload, testWebhook)
	require.Error(t, err)
	require.Zero(t, f.posts)
}

func TestChecksumsRejectUnsafeDuplicateOrChangedEvidence(t *testing.T) {
	digest := strings.Repeat("a", 64)
	line := digest + "  " + sourcebundle.WebUIArchiveFilename + "\n"
	require.NoError(t, verifyChecksum([]byte(line), sourcebundle.WebUIArchiveFilename, digest))
	for _, raw := range []string{"", line + line, strings.Replace(line, "  ", " ", 1),
		strings.Replace(line, digest, strings.Repeat("b", 64), 1), line + digest + "  ../outside\n"} {
		require.Error(t, verifyChecksum([]byte(raw), sourcebundle.WebUIArchiveFilename, digest))
	}
}

func TestManifestJSONRejectsDuplicateFieldsAndTrailingData(t *testing.T) {
	require.NoError(t, uniqueJSON([]byte(`{"nested":[{"a":1},{"a":2}]}`)))
	for _, raw := range []string{`{"version":1,"version":2}`, `{"assets":[{"name":1,"name":2}]}`, `{} {}`, `{"bad":`} {
		require.Error(t, uniqueJSON([]byte(raw)))
	}
}

func TestWebhookValidationRejectsOtherDestinationsWithoutLeaksOrRequests(t *testing.T) {
	require.NoError(t, validateWebhook(testWebhook))
	for _, webhook := range []string{"", strings.Replace(testWebhook, "https:", "http:", 1),
		strings.Replace(testWebhook, "275032", "123", 1), strings.Replace(testWebhook, "/bifroest/", "/other/", 1),
		testWebhook + "?secret=leak", testWebhook + "#fragment",
		strings.Replace(testWebhook, "copr.fedorainfracloud.org", "untrusted.invalid", 1),
		strings.Replace(testWebhook, "/12345678-1234-1234-1234-123456789abc/", "/invalid/", 1),
		strings.Replace(testWebhook, "https://", "https://user@", 1)} {
		f := newFixture(t)
		_, err := f.client().Submit(t.Context(), f.payload, webhook)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "12345678")
		require.NotContains(t, err.Error(), "secret=leak")
		require.Empty(t, f.requests)
	}
}

func TestSubmitPostsOnePinnedPayloadAfterVerification(t *testing.T) {
	f := newFixture(t)
	id, err := f.client().Submit(t.Context(), f.payload, testWebhook)
	require.NoError(t, err)
	require.Equal(t, int64(11459616), id)
	require.Equal(t, 1, f.posts)
	require.Len(t, f.requests, 3)
	require.Equal(t, "POST "+testWebhook, f.requests[2])
	require.Equal(t, "https://copr.fedorainfracloud.org/coprs/build/11459616/", BuildURL(id))
}

func TestSubmissionFailureIsNotRetriedOrLeaked(t *testing.T) {
	for _, test := range []struct {
		status int
		body   string
		err    error
	}{
		{http.StatusOK, "<html>login</html>", nil}, {http.StatusOK, "0\n", nil},
		{http.StatusCreated, "42\n", nil}, {http.StatusTemporaryRedirect, "redirect", nil},
		{http.StatusInternalServerError, testWebhook, nil}, {http.StatusOK, strings.Repeat("9", 129), nil},
		{http.StatusOK, strings.Repeat("9", 100), nil}, {0, "", errors.New("network failure: " + testWebhook)},
	} {
		f := newFixture(t)
		f.postStatus, f.postBody, f.postError = test.status, test.body, test.err
		_, err := f.client().Submit(t.Context(), f.payload, testWebhook)
		require.ErrorContains(t, err, "check COPR before retrying")
		require.NotContains(t, err.Error(), "12345678")
		require.NotContains(t, err.Error(), testWebhook)
		require.Equal(t, 1, f.posts)
		require.Len(t, f.requests, 3, "never follow a POST redirect")
	}
}

func TestMetadataRedirectsOnlyAllowHTTPSGitHubAssets(t *testing.T) {
	for _, destination := range []string{"http://github.com/file", "https://untrusted.invalid/file",
		"https://user@github.com/file", "https://github.com:123/file",
		"https://release-assets.githubusercontent.com/" + manifestAsset} {
		t.Run(destination, func(t *testing.T) {
			f := newFixture(t)
			client := f.client()
			original := client.HTTP.Transport
			client.HTTP.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if len(f.requests) == 0 {
					f.requests = append(f.requests, "redirect")
					result := response(http.StatusFound, "")
					result.Header.Set("Location", destination)
					return result, nil
				}
				return original.RoundTrip(request)
			})
			err := client.Verify(t.Context(), f.payload)
			if strings.Contains(destination, "release-assets.githubusercontent.com") {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
				require.Len(t, f.requests, 1)
			}
			require.Zero(t, f.posts)
		})
	}
}

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }

func TestMetadataReadsAreBoundedAndCloseResponses(t *testing.T) {
	body := &trackedBody{Reader: strings.NewReader("too large")}
	client := Client{HTTP: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
	})}}
	_, err := client.download(context.Background(), "v1.2.3", manifestAsset, 3)
	require.ErrorContains(t, err, "size limit")
	require.True(t, body.closed)
}
