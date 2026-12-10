package docsite

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ServeProductionPreview builds once and serves the artifact through the same
// two mounts as the public Worker. The development watcher is independent.
func ServeProductionPreview(ctx context.Context, root, destination, baseURL string, release *ReleaseData) error {
	if release == nil || !release.Verified {
		return fmt.Errorf("production preview requires verified release data")
	}
	prefix := "/" + release.Version + "/"
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme != "http" || base.User != nil ||
		(base.Hostname() != "localhost" && base.Hostname() != "127.0.0.1") ||
		base.Port() == "" || base.Port() == "0" || base.EscapedPath() != prefix ||
		base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return fmt.Errorf("production preview requires a loopback HTTP --base-url with an explicit port and path %s", prefix)
	}
	address := net.JoinHostPort("127.0.0.1", base.Port())
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", address)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()

	if err := BuildSite(ctx, root, destination, baseURL, release); err != nil {
		return err
	}
	handler, err := productionPreviewHandler(destination, release.Version)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	fmt.Printf("Production preview (same artifact): %s and %s\n", base.ResolveReference(&url.URL{Path: "/"}), base)
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func productionPreviewHandler(directory, tag string) (http.Handler, error) {
	type versionEntry struct {
		Tag     string   `json:"tag"`
		Title   string   `json:"title"`
		Path    string   `json:"path"`
		Aliases []string `json:"aliases,omitempty"`
		Latest  bool     `json:"latest,omitempty"`
	}
	var published []versionEntry
	if err := json.Unmarshal(previewVersions, &published); err != nil {
		return nil, err
	}
	prefix := "/" + tag + "/"
	latest := versionEntry{Tag: tag, Title: strings.TrimPrefix(tag, "v"), Path: "/", Aliases: []string{"/latest/", prefix}, Latest: true}
	versions := []versionEntry{latest}
	mux := http.NewServeMux()
	for _, entry := range published {
		if entry.Tag == tag {
			continue
		}
		entry.Path, entry.Aliases, entry.Latest = "/"+entry.Tag+"/", nil, false
		versions = append(versions, entry)
		mux.HandleFunc("GET "+entry.Path, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://bifroest.engity.org"+r.URL.RequestURI(), http.StatusTemporaryRedirect)
		})
	}
	releaseMetadata := map[string]any{"isLatest": true, "prerelease": false, "latest": latest}
	for path, data := range map[string]any{
		"/versions-v2.json": versions, "/release.json": releaseMetadata, prefix + "release.json": releaseMetadata,
	} {
		body, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		})
	}
	files := http.FileServer(http.Dir(directory))
	mux.Handle("GET "+prefix, http.StripPrefix(strings.TrimSuffix(prefix, "/"), files))
	mux.Handle("GET /latest/{$}", http.RedirectHandler("/", http.StatusTemporaryRedirect))
	mux.Handle("GET /", files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept-Encoding")
		if r.Method != http.MethodGet || r.Header.Get("Range") != "" || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
			mux.ServeHTTP(w, r)
			return
		}
		response := &previewGzipResponse{ResponseWriter: w}
		mux.ServeHTTP(response, r)
		if response.writer != nil {
			_ = response.writer.Close()
		}
	}), nil
}

func acceptsGzip(header string) bool {
	for encoding := range strings.SplitSeq(header, ",") {
		name, params, _ := strings.Cut(encoding, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		if weight, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			q, err := strconv.ParseFloat(weight, 64)
			return err == nil && q > 0 && q <= 1
		}
		return true
	}
	return false
}

// Compress text on the wire without altering the artifact (and its integrity
// hashes). Binary files, redirects and partial responses stay untouched.
type previewGzipResponse struct {
	http.ResponseWriter
	wroteHeader bool
	writer      *gzip.Writer
}

func (w *previewGzipResponse) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	contentType, _, _ := strings.Cut(w.Header().Get("Content-Type"), ";")
	if status == http.StatusOK && (strings.HasPrefix(contentType, "text/") ||
		contentType == "application/json" || contentType == "application/javascript" ||
		contentType == "image/svg+xml") {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Del("Content-Length")
		w.Header().Del("Accept-Ranges")
		w.writer = gzip.NewWriter(w.ResponseWriter)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *previewGzipResponse) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.writer != nil {
		return w.writer.Write(data)
	}
	return w.ResponseWriter.Write(data)
}
