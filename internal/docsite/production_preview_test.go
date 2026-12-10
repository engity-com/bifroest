package docsite

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProductionPreviewMounts(t *testing.T) {
	const prefix = "/v1.1.2"
	const document = `<link rel="stylesheet" href="/v1.1.2/css/main.min.hash.css">`
	const stylesheet = `body{color:red}`
	directory := t.TempDir()
	for file, body := range map[string]string{
		"setup/docker/index.html": document, "css/main.min.hash.css": stylesheet,
	} {
		target := filepath.Join(directory, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	handler, err := productionPreviewHandler(directory, "v1.1.2")
	if err != nil {
		t.Fatal(err)
	}
	request := func(path, encoding, byteRange string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept-Encoding", encoding)
		req.Header.Set("Range", byteRange)
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		return resp
	}

	for _, mount := range []string{"", prefix} {
		if resp := request(mount+"/setup/docker/", "gzip;q=0", ""); resp.Code != http.StatusOK ||
			resp.Body.String() != document || resp.Header().Get("Content-Encoding") != "" {
			t.Fatalf("%s: latest alias and version must serve identical unmodified HTML", mount)
		}
		if resp := request(mount+"/release.json", "", ""); resp.Code != http.StatusOK ||
			!strings.Contains(resp.Body.String(), `"isLatest":true`) {
			t.Fatalf("%s: missing simulated latest-release metadata", mount)
		}
	}
	cssPath := prefix + "/css/main.min.hash.css"
	response := request(cssPath, "br, gzip", "")
	if response.Code != http.StatusOK || response.Header().Get("Content-Encoding") != "gzip" ||
		response.Header().Get("Vary") != "Accept-Encoding" || response.Header().Get("Content-Length") != "" {
		t.Fatalf("stylesheet not served with negotiated gzip: %d %v", response.Code, response.Header())
	}
	reader, err := gzip.NewReader(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	if body, err := io.ReadAll(reader); err != nil || string(body) != stylesheet {
		t.Fatalf("gzip altered stylesheet content: %q, %v", body, err)
	}
	if resp := request(cssPath, "gzip", "bytes=0-3"); resp.Code != http.StatusPartialContent ||
		resp.Body.String() != "body" || resp.Header().Get("Content-Encoding") != "" {
		t.Fatal("partial transfers must not be compressed")
	}
	if resp := request("/versions-v2.json", "", ""); resp.Code != http.StatusOK ||
		!strings.Contains(resp.Body.String(), "\"aliases\":[\"/latest/\",\""+prefix+"/\"]") {
		t.Fatal("simulated version menu is missing the local release alias")
	}
	if resp := request("/v1.0.0/", "", ""); resp.Header().Get("Location") != "https://bifroest.engity.org/v1.0.0/" {
		t.Fatal("unavailable old versions must open the corresponding public docs")
	}
}
