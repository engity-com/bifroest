// Package copr submits pinned release sources to COPR; it does not build SRPMs.
package copr

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/engity-com/bifroest/internal/sourcebundle"
)

const (
	project       = "engity-com/bifroest"
	manifestAsset = "bifroest-release-manifest.json"
	checksumAsset = "bifroest-checksums.txt"
)

var (
	releasePattern  = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta)[1-9][0-9]*)?$`)
	revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	checksumPattern = regexp.MustCompile(`^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._+~-]*)$`)
	webhookPattern  = regexp.MustCompile(`^/webhooks/custom/275032/([0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/bifroest/$`)
	buildIDPattern  = regexp.MustCompile(`^[1-9][0-9]*\n?$`)
)

type Payload struct {
	SchemaVersion int    `json:"schemaVersion"`
	Tag           string `json:"tag"`
	Revision      string `json:"revision"`
	SourceSHA256  string `json:"sourceSHA256"`
}

func (p Payload) Validate() error {
	if p.SchemaVersion != 1 || !releasePattern.MatchString(p.Tag) ||
		!revisionPattern.MatchString(p.Revision) || !digestPattern.MatchString(p.SourceSHA256) {
		return fmt.Errorf("a fixed release tag, revision and prepared-source SHA256 are required")
	}
	return nil
}

// Client uses anonymous HTTPS downloads. It never uses a GitHub token.
// HTTP may supply a transport for tests; redirect restrictions still apply.
type Client struct {
	HTTP *http.Client
}

func (c Client) client(post bool) *http.Client {
	result := http.Client{Timeout: time.Minute}
	if c.HTTP != nil {
		result = *c.HTTP
		if result.Timeout <= 0 {
			result.Timeout = time.Minute
		}
	}
	result.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if post {
			return http.ErrUseLastResponse
		}
		u := request.URL
		allowed := u.Hostname() == "github.com" || u.Hostname() == "release-assets.githubusercontent.com" || u.Hostname() == "objects.githubusercontent.com"
		if len(via) >= 10 || u.Scheme != "https" || !allowed || u.User != nil || u.Port() != "" && u.Port() != "443" {
			return fmt.Errorf("unsafe release asset redirect")
		}
		return nil
	}
	return &result
}

func (c Client) download(ctx context.Context, tag, name string, maximum int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://github.com/"+project+"/releases/download/"+tag+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "bifroest-copr-release")
	response, err := c.client(false).Do(request)
	if err != nil {
		return nil, fmt.Errorf("cannot download %s: %w", name, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cannot download %s: HTTP %d", name, response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maximum {
		return nil, fmt.Errorf("release metadata exceeds size limit")
	}
	return raw, nil
}

// Verify binds published metadata to the exact successful workflow input.
func (c Client) Verify(ctx context.Context, payload Payload) error {
	if err := payload.Validate(); err != nil {
		return err
	}
	raw, err := c.download(ctx, payload.Tag, manifestAsset, 2<<20)
	if err != nil {
		return err
	}
	if err := uniqueJSON(raw); err != nil {
		return err
	}
	var manifest struct {
		SchemaVersion         int    `json:"schemaVersion"`
		Project               string `json:"project"`
		Version               string `json:"version"`
		Revision              string `json:"revision"`
		ManifestAsset         string `json:"manifestAsset"`
		ChecksumAsset         string `json:"checksumAsset"`
		SourceWithWebUIBundle string `json:"sourceWithWebUIBundle"`
		Assets                []*struct {
			Name      string `json:"name"`
			Digest    string `json:"digest"`
			MediaType string `json:"mediaType"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("invalid release manifest: %w", err)
	}
	if manifest.SchemaVersion != 2 || manifest.Project != project || manifest.Version != payload.Tag ||
		manifest.Revision != payload.Revision || manifest.ManifestAsset != manifestAsset ||
		manifest.ChecksumAsset != checksumAsset || manifest.SourceWithWebUIBundle != sourcebundle.WebUIArchiveFilename {
		return fmt.Errorf("release manifest identity mismatch")
	}
	found := 0
	for _, asset := range manifest.Assets {
		if asset == nil {
			return fmt.Errorf("invalid release asset inventory")
		}
		if asset.Name == sourcebundle.WebUIArchiveFilename {
			found++
			if asset.Digest != "sha256:"+payload.SourceSHA256 || asset.MediaType != "application/tar+zstd" {
				return fmt.Errorf("prepared source digest differs from the release build")
			}
		}
	}
	if found != 1 {
		return fmt.Errorf("expected exactly one prepared source release asset")
	}
	checksums, err := c.download(ctx, payload.Tag, checksumAsset, 1<<20)
	if err != nil {
		return err
	}
	if err := verifyChecksum(checksums, manifestAsset, fmt.Sprintf("%x", sha256.Sum256(raw))); err != nil {
		return err
	}
	return verifyChecksum(checksums, sourcebundle.WebUIArchiveFilename, payload.SourceSHA256)
}

func verifyChecksum(raw []byte, name, digest string) error {
	entries := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		match := checksumPattern.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
		if len(match) != 3 || entries[match[2]] != "" {
			return fmt.Errorf("invalid or duplicate release checksum entry")
		}
		entries[match[2]] = match[1]
	}
	if entries[name] != digest {
		return fmt.Errorf("release checksum mismatch for %s", name)
	}
	return nil
}

// uniqueJSON rejects ambiguous duplicate object fields, including nested fields.
func uniqueJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value func() error
	value = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		switch token {
		case json.Delim('{'):
			seen := map[string]bool{}
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := token.(string)
				if !ok || seen[name] {
					return fmt.Errorf("invalid or duplicate JSON field")
				}
				seen[name] = true
				if err := value(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
		case json.Delim('['):
			for decoder.More() {
				if err := value(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
		}
		return err
	}
	if err := value(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON data")
	}
	return nil
}

func validateWebhook(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "copr.fedorainfracloud.org" ||
		u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || !webhookPattern.MatchString(u.Path) {
		// Never include the secret-bearing URL, even as a wrapped parse error.
		return fmt.Errorf("expected the engity/bifroest custom webhook URL for package bifroest")
	}
	return nil
}

func (c Client) Submit(ctx context.Context, payload Payload, webhook string) (int64, error) {
	if err := payload.Validate(); err != nil {
		return 0, err
	}
	if err := validateWebhook(webhook); err != nil {
		return 0, err
	}
	if err := c.Verify(ctx, payload); err != nil {
		return 0, err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(raw))
	if err != nil {
		return 0, fmt.Errorf("cannot create COPR submission request")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "bifroest-copr-release")
	request.GetBody = nil // Do not replay a POST, including after a lost response.
	response, err := c.client(true).Do(request)
	if err != nil {
		return 0, fmt.Errorf("COPR submission failed; check COPR before retrying")
	}
	defer func() { _ = response.Body.Close() }()
	raw, err = io.ReadAll(io.LimitReader(response.Body, 129))
	if err != nil || response.StatusCode != http.StatusOK || len(raw) > 128 || !buildIDPattern.Match(raw) {
		return 0, fmt.Errorf("unexpected COPR submission response; check COPR before retrying")
	}
	id, err := strconv.ParseInt(strings.TrimSuffix(string(raw), "\n"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid COPR build ID; check COPR before retrying")
	}
	return id, nil
}

func BuildURL(id int64) string {
	return fmt.Sprintf("https://copr.fedorainfracloud.org/coprs/build/%d/", id)
}
