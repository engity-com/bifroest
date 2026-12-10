package docsite

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Construct a complete synthetic manifest from the actual build platform
// model. No fixture is labeled as a published Bifröst release.
func releaseFixture(t *testing.T, schema int) ([]byte, []string) {
	t.Helper()
	manifest := map[string]any{
		"schemaVersion": schema, "project": "engity-com/bifroest", "version": "v1.2.3-beta1",
		"manifestAsset": "bifroest-release-manifest.json", "checksumAsset": "bifroest-checksums.txt",
		"registry": "ghcr.io/engity-com/bifroest",
	}
	names := map[string]bool{}
	var variants []map[string]any
	keys := make([]string, 0)
	for key := range releasePlatforms() {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		parts := strings.Split(key, "/")
		prefix := "bifroest-" + strings.Join(parts, "-")
		extension := ".tgz"
		if parts[0] == "windows" {
			extension = ".zip"
		}
		v := map[string]any{"os": parts[0], "architecture": parts[1], "edition": parts[2], "archive": prefix + extension}
		sboms := map[string]any{}
		addSubject := func(subject, name string) {
			names[name+".spdx.json"], names[name+".cdx.json"] = true, true
			sboms[subject] = map[string]any{"spdx": name + ".spdx.json", "cycloneDx": name + ".cdx.json"}
		}
		names[prefix+extension] = true
		addSubject("archive", prefix+extension)
		if schema == 1 {
			v["notice"] = prefix + ".third-party-notices.txt"
			names[prefix+".third-party-notices.txt"] = true
		} else if parts[0] == "linux" {
			for format, extension := range map[string]string{"deb": ".deb", "rpm": ".rpm", "archlinux": ".pkg.tar.zst", "apk": ".apk"} {
				if format == "apk" && parts[2] != "generic" {
					continue
				}
				v[format], names[prefix+extension] = prefix+extension, true
				addSubject(format, prefix+extension)
			}
		} else {
			installer := ".pkg"
			if parts[0] == "windows" {
				installer = ".msi"
			}
			v["installer"], names[prefix+installer] = prefix+installer, true
			addSubject("installer", prefix+installer)
		}
		if releasePlatforms()[key] {
			v["image"] = map[string]any{
				"tag":               "ghcr.io/engity-com/bifroest:" + parts[2] + "-1.2.3-beta1",
				"platformDigest":    "sha256:" + strings.Repeat("a", 64),
				"platformReference": "ghcr.io/engity-com/bifroest@sha256:" + strings.Repeat("a", 64),
			}
			addSubject("image", prefix+"-image")
		}
		v["sboms"] = sboms
		variants = append(variants, v)
	}
	manifest["sourceBundle"] = "bifroest-source-bundle.tzst"
	manifest["sourceWithWebUIBundle"] = "bifroest-source-with-webui-bundle.tzst"
	manifest["chart"] = map[string]string{"version": "1.2.3-beta1", "asset": "bifroest-1.2.3-beta1.tgz"}
	for _, name := range []string{"bifroest-source-bundle.tzst", "bifroest-source-with-webui-bundle.tzst", "bifroest-1.2.3-beta1.tgz"} {
		names[name] = true
	}
	manifest["variants"] = variants
	var assets []map[string]string
	var published []string
	for name := range names {
		assets = append(assets, map[string]string{"name": name})
		published = append(published, name)
	}
	manifest["assets"] = assets
	published = append(published, "bifroest-release-manifest.json", "bifroest-checksums.txt")
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return raw, published
}

func TestReleaseValidation(t *testing.T) {
	for _, schema := range []int{1, 2} {
		t.Run(strconv.Itoa(schema), func(t *testing.T) {
			raw, published := releaseFixture(t, schema)
			data, err := ValidateRelease(raw, published, "v1.2.3-beta1")
			if err != nil {
				t.Fatal(err)
			}
			if !data.Verified || len(data.Images) == 0 || len(releasePlatforms()) != 14 {
				t.Fatalf("unexpected release projection: %+v", data)
			}
			if len(data.Sources) != 2 || data.Chart == nil || data.Chart.Version != "1.2.3-beta1" {
				t.Fatalf("source/chart projection missing: %+v", data)
			}
			for _, p := range data.Packages {
				if !strings.Contains(p.URL, "/v1.2.3-beta1/") || p.SPDX == "" || p.CycloneDX == "" {
					t.Fatalf("package/SBOM mismatch: %+v", p)
				}
			}
		})
	}
}

func TestSourceBundleNames(t *testing.T) {
	raw, published := releaseFixture(t, 2)
	for _, legacy := range []bool{false, true} {
		var manifest map[string]any
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		inventory := slices.Clone(published)
		if legacy {
			for _, key := range []string{"sourceBundle", "sourceWithWebUIBundle"} {
				old := manifest[key].(string)
				name := strings.Replace(old, "bifroest-", "bifroest-v1.2.3-beta1-", 1)
				manifest[key] = name
				for _, asset := range manifest["assets"].([]any) {
					if asset.(map[string]any)["name"] == old {
						asset.(map[string]any)["name"] = name
					}
				}
				inventory[slices.Index(inventory, old)] = name
			}
		}
		input, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		data, err := ValidateRelease(input, inventory, "v1.2.3-beta1")
		if err != nil {
			t.Fatal(err)
		}
		for _, source := range data.Sources {
			if !strings.HasSuffix(source.URL, "/"+source.Name) ||
				!strings.Contains(source.URL, "/v1.2.3-beta1/") ||
				!strings.HasSuffix(source.ChecksumURL, "/v1.2.3-beta1/bifroest-checksums.txt") {
				t.Fatalf("source download/checksum mismatch: %+v", source)
			}
		}
	}
}

func TestReleaseRejectsInconsistentInputs(t *testing.T) {
	raw, published := releaseFixture(t, 2)
	tests := map[string]func(map[string]any){
		"schema":            func(m map[string]any) { m["schemaVersion"] = 3 },
		"version":           func(m map[string]any) { m["version"] = "v9.9.9" },
		"project":           func(m map[string]any) { m["project"] = "other/project" },
		"missing variant":   func(m map[string]any) { m["variants"] = m["variants"].([]any)[1:] },
		"duplicate variant": func(m map[string]any) { v := m["variants"].([]any); m["variants"] = append(v, v[0]) },
		"unknown package":   func(m map[string]any) { m["variants"].([]any)[0].(map[string]any)["archive"] = "missing.tgz" },
		"missing SBOM": func(m map[string]any) {
			v := m["variants"].([]any)[0].(map[string]any)
			delete(v["sboms"].(map[string]any)["archive"].(map[string]any), "spdx")
		},
		"missing installer SBOM": func(m map[string]any) {
			for _, variant := range m["variants"].([]any) {
				v := variant.(map[string]any)
				if v["installer"] != nil {
					delete(v["sboms"].(map[string]any), "installer")
					return
				}
			}
		},
		"orphaned installer SBOM": func(m map[string]any) {
			for _, variant := range m["variants"].([]any) {
				v := variant.(map[string]any)
				if v["installer"] != nil {
					delete(v, "installer")
					return
				}
			}
		},
		"wrong native package platform": func(m map[string]any) {
			var linux, windows map[string]any
			for _, variant := range m["variants"].([]any) {
				v := variant.(map[string]any)
				if v["os"] == "linux" {
					linux = v
				}
				if v["os"] == "windows" {
					windows = v
				}
			}
			windows["deb"] = linux["deb"]
			windows["sboms"].(map[string]any)["deb"] = linux["sboms"].(map[string]any)["deb"]
		},
		"path traversal": func(m map[string]any) { m["assets"].([]any)[0].(map[string]any)["name"] = "../bad.tgz" },
		"chart version":  func(m map[string]any) { m["chart"] = map[string]any{"version": "9.9.9", "asset": "missing.tgz"} },
		"wrong image version": func(m map[string]any) {
			for _, value := range m["variants"].([]any) {
				if image, ok := value.(map[string]any)["image"].(map[string]any); ok {
					image["tag"] = "ghcr.io/engity-com/bifroest:generic-9.9.9"
					return
				}
			}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			mutate(m)
			changed, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ValidateRelease(changed, published, "v1.2.3-beta1"); err == nil {
				t.Fatal("inconsistent release was accepted")
			}
		})
	}
	for name, inventory := range map[string][]string{
		"missing asset":    published[1:],
		"unexpected asset": append(slices.Clone(published), "unexpected.bin"),
		"no inventory":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ValidateRelease(raw, inventory, "v1.2.3-beta1"); err == nil {
				t.Fatal("bad inventory accepted")
			}
		})
	}
}

func TestSourceAssetsRejectExplicitInvalidValues(t *testing.T) {
	raw, published := releaseFixture(t, 2)
	for _, key := range []string{"sourceBundle", "sourceWithWebUIBundle"} {
		for _, value := range []any{nil, "", 42, "../bundle.tzst", "bifroest-source-bundle.zip"} {
			t.Run(key+"/"+stringMustJSON(t, value), func(t *testing.T) {
				var manifest map[string]any
				if err := json.Unmarshal(raw, &manifest); err != nil {
					t.Fatal(err)
				}
				manifest[key] = value
				if _, err := ValidateRelease([]byte(stringMustJSON(t, manifest)), published, "v1.2.3-beta1"); err == nil {
					t.Fatalf("explicit invalid %s accepted: %v", key, value)
				}
			})
		}
	}
}

func stringMustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestPublishedAssetNames(t *testing.T) {
	for _, raw := range []string{
		"a.tgz\nb.json\n",
		`[{"name":"a.tgz"},{"name":"b.json"}]`,
		`{"tag_name":"v1.2.3","assets":[{"name":"a.tgz"},{"name":"b.json"}]}`,
	} {
		names, err := PublishedAssetNames([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		var actual []string
		for _, name := range names {
			if strings.TrimSpace(name) != "" {
				actual = append(actual, name)
			}
		}
		if !slices.Equal(actual, []string{"a.tgz", "b.json"}) {
			t.Fatalf("published asset names changed: %v", names)
		}
	}
	for _, raw := range []string{`{`, `{}`, `[]`, `[{}]`, `{"assets":null}`} {
		if _, err := PublishedAssetNames([]byte(raw)); err == nil {
			t.Fatalf("invalid saved release JSON accepted: %s", raw)
		}
	}
}
func TestContainerReferences(t *testing.T) {
	digest := "sha256:" + strings.Repeat("b", 64)
	for name, image := range map[string]imageProjection{
		"tag":             {Tag: "ghcr.io/engity-com/bifroest:generic-1.2.3"},
		"legacy URL":      {Tag: "https://github.com/engity-com/bifroest/pkgs/container/bifroest?tag=generic-1.2.3"},
		"embedded digest": {Tag: "ghcr.io/engity-com/bifroest:generic-1.2.3@" + digest},
		"platform digest": {Tag: "ghcr.io/engity-com/bifroest:generic-1.2.3", PlatformDigest: digest, PlatformReference: "ghcr.io/engity-com/bifroest@" + digest},
	} {
		t.Run(name, func(t *testing.T) {
			ref, err := containerReference(image, "ghcr.io/engity-com/bifroest")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(ref, ":generic-1.2.3") {
				t.Fatal(ref)
			}
			if got := containerPackageURL(ref); got != "https://github.com/engity-com/bifroest/pkgs/container/bifroest?tag=generic-1.2.3" {
				t.Fatalf("package link does not match image tag: %s", got)
			}
			if name == "embedded digest" || name == "platform digest" {
				if !strings.HasSuffix(ref, "@"+digest) {
					t.Fatal(ref)
				}
			}
		})
	}
	for _, image := range []imageProjection{
		{Tag: "image:bad tag"},
		{Tag: "image:generic", PlatformDigest: "sha256:bad"},
		{Tag: "image:generic", PlatformDigest: digest, PlatformReference: "ghcr.io/other@sha256:" + strings.Repeat("c", 64)},
	} {
		if _, err := containerReference(image, ""); err == nil {
			t.Fatalf("accepted invalid image: %+v", image)
		}
	}
}
