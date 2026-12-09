// Package browsergo builds the Go-owned browser resources without Bun or npm.
// Both the upstream frontend and distribution builds use this implementation.
package browsergo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/engity-com/bifroest/internal/build/browser"
	"github.com/engity-com/bifroest/internal/build/gotool"
	"github.com/engity-com/bifroest/internal/build/licensing"
	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/internal/toolcatalog"
)

func digest(raw []byte) string {
	value := sha256.Sum256(raw)
	return hex.EncodeToString(value[:])
}

func writeJSON(name string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(name, append(raw, '\n'), 0644)
}

func Build(ctx context.Context, output, kind string) error {
	if !slices.Contains([]string{"key", "transfer", "evidence"}, kind) {
		return fmt.Errorf("unsupported browser Go component %q", kind)
	}
	root, err := os.Getwd()
	if err != nil {
		return err
	}
	compiler, err := gotool.ReadCompiler(ctx, root)
	if err != nil {
		return err
	}
	licenseFile, _, err := compiler.License(root)
	if err != nil {
		return err
	}
	standard, err := os.ReadFile(licenseFile)
	if err != nil {
		return err
	}
	runtimeFile := filepath.Join(compiler.Root, "lib", "wasm", "wasm_exec.js")
	runtime, err := os.ReadFile(runtimeFile)
	if err != nil {
		return err
	}
	// Release builds keep the reviewed compiler-runtime input hash. Native
	// distribution compilers instead supply their own runtime; its actual hash
	// is recorded and verified together with the newly compiled WASM outputs.
	if !toolcatalog.SkipVersionChecks() && digest(runtime) != "0c949f4996f9a89698e4b5c586de32249c3b69b7baadb64d220073cc04acba14" {
		return fmt.Errorf("release Go WASM runtime changed; review its pinned hash")
	}
	runtimeSource := "selected GOROOT/lib/wasm/wasm_exec.js"
	if override := os.Getenv("BIFROEST_GO_WASM_EXEC"); override != "" {
		explicit, err := os.ReadFile(override)
		if err != nil {
			return err
		}
		if !bytes.Equal(explicit, runtime) {
			return fmt.Errorf("explicit WASM runtime does not match the selected compiler")
		}
		runtimeSource = "explicit operator-provided runtime override"
	}
	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(output, "go-wasm-exec.js"), runtime, 0644); err != nil {
		return err
	}
	name := "browser-" + kind
	work, err := os.MkdirTemp(filepath.Join(root, "var"), ".browser-go-")
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Join(root, "var"), 0755); err != nil {
			return err
		}
		work, err = os.MkdirTemp(filepath.Join(root, "var"), ".browser-go-")
	}
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }()
	target := filepath.Join(work, name+".wasm")
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", target, "./cmd/"+name)
	env := gotool.Environment(os.Environ(), sourcebundle.HasWebUI(os.DirFS(root)))
	for i, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "GOOS":
			env[i] = "GOOS=js"
		case "GOARCH":
			env[i] = "GOARCH=wasm"
		case "GOFLAGS":
			mode := "readonly"
			if _, err := os.Stat(filepath.Join(root, sourcebundle.Filename)); err == nil {
				mode = "vendor"
			}
			env[i] = "GOFLAGS=-mod=" + mode
		}
	}
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = root, env, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s: %w", name, err)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return err
	}
	limit := 8 << 20
	if kind == "evidence" {
		limit = 24 << 20
	}
	if len(raw) > limit {
		return fmt.Errorf("%s exceeds its uncompressed WASM limit", name)
	}
	metadata := map[string]any{
		"schema": "bifroest-" + name + "-components-v1", "toolchain": compiler.Version,
		"runtimeSHA256": digest(runtime), "runtimeSource": runtimeSource,
		"wasmSHA256": digest(raw),
		"project":    map[string]string{"module": licensing.ProjectModule, "license": "Apache-2.0"},
	}
	payload, filename := raw, name+".wasm"
	if kind == "evidence" {
		var compressed bytes.Buffer
		writer, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
		if err != nil {
			return err
		}
		if _, err := writer.Write(raw); err != nil {
			return err
		}
		if err := writer.Close(); err != nil {
			return err
		}
		payload, filename = compressed.Bytes(), filename+".gz"
		if len(payload) > 8<<20 {
			return fmt.Errorf("compressed browser evidence exceeds the public asset limit")
		}
		metadata["compression"], metadata["rawBytes"], metadata["compressedBytes"] = "gzip", len(raw), len(payload)
		metadata["compressedSHA256"] = digest(payload)
	}
	if err := os.WriteFile(filepath.Join(output, filename), payload, 0644); err != nil {
		return err
	}
	modules, err := licensing.CollectBrowserLicenses(ctx, "./cmd/"+name)
	if err != nil {
		return err
	}
	licenses := map[string]string{}
	var moduleNames []string
	var moduleMetadata []map[string]any
	project, err := os.ReadFile(filepath.Join(root, "LICENSES", "Apache-2.0.txt"))
	if err != nil {
		return err
	}
	var notices strings.Builder
	fmt.Fprintf(&notices, "Bifröst %s: Apache-2.0\n%s\n\n%s runtime and standard library: BSD-3-Clause\n%s\n", name, project, compiler.Version, standard)
	for _, module := range modules {
		moduleNames = append(moduleNames, module.Module)
		licenses[module.Module] = module.License
		var files []map[string]string
		fmt.Fprintf(&notices, "\n%s\nLicense: %s\n", module.Module, module.License)
		for _, file := range module.Files {
			files = append(files, map[string]string{"path": file.Path, "sha256": file.SHA256})
			fmt.Fprintf(&notices, "%s\n%s\n", file.Path, file.Text)
		}
		moduleMetadata = append(moduleMetadata, map[string]any{"module": module.Module, "license": module.License, "files": files})
	}
	if kind == "key" {
		metadata["modules"], metadata["moduleLicenses"] = moduleNames, licenses
	} else {
		metadata["modules"] = moduleMetadata
	}
	if err := writeJSON(filepath.Join(output, name+"-components.json"), metadata); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(output, name+"-licenses.txt"), []byte(notices.String()), 0644); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(output, "third-party-licenses.txt"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintf(file, "\n\nGo/WASM %s notices\n\n%s", name, notices.String())
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}

// Finalize consumes only the verified prepared UI; none of its source metadata
// is rewritten to pretend that the distribution used the upstream compiler.
func Finalize(ctx context.Context, revision string) error {
	root := os.DirFS(".")
	prepared, _, err := browser.Read(root, sourcebundle.WebUIManifest)
	if err != nil {
		return err
	}
	if prepared.Schema != browser.PreparedSchema || prepared.Revision != revision {
		return fmt.Errorf("prepared browser UI has the wrong source identity")
	}
	const output = "pkg/webui/assets"
	if err := browser.VerifyFiles(os.DirFS(output), prepared.Assets); err != nil {
		return err
	}
	if err := browser.VerifyFiles(root, prepared.Inputs); err != nil {
		return err
	}
	allowed := map[string]bool{browser.Filename: true}
	for _, file := range prepared.Assets {
		allowed[file.Name] = true
	}
	for _, name := range []string{"go-wasm-exec.js", "third-party-licenses.txt",
		"browser-key.wasm", "browser-transfer.wasm", "browser-evidence.wasm.gz",
		"browser-key-components.json", "browser-transfer-components.json", "browser-evidence-components.json",
		"browser-key-licenses.txt", "browser-transfer-licenses.txt", "browser-evidence-licenses.txt"} {
		allowed[name] = true
	}
	if err := fs.WalkDir(os.DirFS(output), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if !entry.Type().IsRegular() || !allowed[name] {
			return fmt.Errorf("unexpected browser input before Go regeneration: %s", name)
		}
		return nil
	}); err != nil {
		return err
	}
	frontend, err := os.ReadFile(filepath.Join(output, "frontend-licenses.txt"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(output, "third-party-licenses.txt"), frontend, 0644); err != nil {
		return err
	}
	for _, kind := range []string{"key", "transfer", "evidence"} {
		if err := Build(ctx, output, kind); err != nil {
			return err
		}
	}
	compiler, err := gotool.ReadCompiler(ctx, ".")
	if err != nil {
		return err
	}
	prepared.Schema, prepared.Go = "bifroest-browser-build-v2", compiler.Version
	goModules := map[string]*browser.Component{}
	for _, kind := range []string{"key", "transfer", "evidence"} {
		raw, err := os.ReadFile(filepath.Join(output, "browser-"+kind+"-components.json"))
		if err != nil {
			return err
		}
		var entry struct {
			Modules        json.RawMessage   `json:"modules"`
			ModuleLicenses map[string]string `json:"moduleLicenses"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return err
		}
		modules := entry.ModuleLicenses
		if kind != "key" {
			var values []struct{ Module, License string }
			if err := json.Unmarshal(entry.Modules, &values); err != nil {
				return err
			}
			modules = map[string]string{}
			for _, value := range values {
				modules[value.Module] = value.License
			}
		}
		artifact := "browser-" + kind + ".wasm"
		if kind == "evidence" {
			artifact += ".gz"
		}
		for coordinate, license := range modules {
			at := strings.LastIndex(coordinate, "@")
			if at < 1 {
				return fmt.Errorf("browser Go dependency lacks its version")
			}
			component := goModules[coordinate]
			if component == nil {
				component = &browser.Component{
					Ecosystem: "golang", Name: coordinate[:at], Version: coordinate[at+1:], License: license,
					LicenseTextSource: "go-licenses report/save with the shared release license policy",
				}
				goModules[coordinate] = component
			}
			if component.License != license {
				return fmt.Errorf("browser Go license inventories disagree")
			}
			component.Artifacts = append(component.Artifacts, artifact)
		}
	}
	for _, component := range goModules {
		slices.Sort(component.Artifacts)
		prepared.Components = append(prepared.Components, *component)
	}
	prepared.Components = append(prepared.Components, browser.Component{
		Ecosystem: "go-runtime", Name: "Go runtime and standard library",
		Version: toolcatalog.GoRelease(compiler.Version), License: "BSD-3-Clause",
		LicenseTextSource: "original license of the selected compiler; checked against the reviewed BSD notice",
		Artifacts:         []string{"browser-evidence.wasm.gz", "browser-key.wasm", "browser-transfer.wasm", "go-wasm-exec.js"},
	})
	slices.SortFunc(prepared.Components, func(a, b browser.Component) int {
		return strings.Compare(a.Ecosystem+"/"+a.Name+"@"+a.Version, b.Ecosystem+"/"+b.Name+"@"+b.Version)
	})
	prepared.Assets = nil
	if err := fs.WalkDir(os.DirFS(output), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || name == browser.Filename {
			return err
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("browser output is not regular: %s", name)
		}
		raw, err := os.ReadFile(filepath.Join(output, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		prepared.Assets = append(prepared.Assets, browser.File{Name: name, Bytes: int64(len(raw)), SHA256: digest(raw)})
		return nil
	}); err != nil {
		return err
	}
	if err := prepared.Validate(); err != nil {
		return err
	}
	return writeJSON(filepath.Join(output, browser.Filename), prepared)
}
