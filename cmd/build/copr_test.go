package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/internal/build/copr"
)

type coprRoundTripFunc func(*http.Request) (*http.Response, error)

func (f coprRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCoprCommandDryRunAndSubmissionUseGoClient(t *testing.T) {
	for _, dryRun := range []bool{true, false} {
		t.Run(fmt.Sprint(dryRun), func(t *testing.T) {
			options := coprSubmitOptions{Tag: "v1.2.3", Revision: strings.Repeat("a", 40),
				SourceSHA256: strings.Repeat("b", 64), DryRun: dryRun}
			const webhook = "https://copr.fedorainfracloud.org/webhooks/custom/275032/12345678-1234-1234-1234-123456789abc/bifroest/"
			t.Setenv("COPR_WEBHOOK_URL", "")
			if !dryRun {
				t.Setenv("COPR_WEBHOOK_URL", webhook)
			}
			manifest := `{"schemaVersion":2,"project":"engity-com/bifroest","version":"v1.2.3","revision":"` +
				options.Revision + `","manifestAsset":"bifroest-release-manifest.json","checksumAsset":"bifroest-checksums.txt",` +
				`"sourceWithWebUIBundle":"bifroest-source-with-webui-bundle.tzst","assets":[{"name":"bifroest-source-with-webui-bundle.tzst",` +
				`"digest":"sha256:` + options.SourceSHA256 + `","mediaType":"application/tar+zstd"}]}`
			posts := 0
			client := copr.Client{HTTP: &http.Client{Transport: coprRoundTripFunc(func(request *http.Request) (*http.Response, error) {
				body := manifest
				if request.Method == http.MethodPost {
					posts++
					require.Equal(t, webhook, request.URL.String())
					body = "11459616\n"
				} else if strings.HasSuffix(request.URL.Path, "bifroest-checksums.txt") {
					body = fmt.Sprintf("%x  bifroest-release-manifest.json\n%s  bifroest-source-with-webui-bundle.tzst\n",
						sha256.Sum256([]byte(manifest)), options.SourceSHA256)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}}
			summary := filepath.Join(t.TempDir(), "summary")
			var output bytes.Buffer
			require.NoError(t, options.run(context.Background(), client, &output, summary))
			if dryRun {
				require.Zero(t, posts)
				require.NoFileExists(t, summary)
				var payload copr.Payload
				require.NoError(t, json.Unmarshal(output.Bytes(), &payload))
				require.Equal(t, copr.Payload{SchemaVersion: 1, Tag: options.Tag,
					Revision: options.Revision, SourceSHA256: options.SourceSHA256}, payload)
			} else {
				require.Equal(t, 1, posts)
				actual, err := os.ReadFile(summary)
				require.NoError(t, err)
				require.Equal(t, output.String(), string(actual))
				require.Contains(t, output.String(), copr.BuildURL(11459616))
			}
			require.NotContains(t, output.String(), webhook)
		})
	}
}
