// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/google/go-github/v65/github"
	"gopkg.in/yaml.v3"
)

const (
	wingetUpstream  = "microsoft"
	wingetFork      = "engity-com"
	wingetCatalog   = "winget-pkgs"
	wingetBase      = "master"
	wingetPath      = "manifests/e/Engity/Bifroest"
	wingetBot       = "engity-bot"
	wingetBotEmail  = "contact@engity.com"
	wingetSmokeTest = "> [!TIP]\n" +
		"> Post-install smoke test: run `bifroest.exe version` (exit code `0`). Running `bifroest.exe` without a subcommand intentionally exits with code `1`."
)

type wingetSubmitOptions struct {
	Tag       string `flag:"tag" required:"true"`
	Manifests string `flag:"manifests" required:"true"`
}

func (o wingetSubmitOptions) submit(ctx context.Context, api *github.Client) (string, error) {
	if !wingetStableTag.MatchString(o.Tag) {
		return "", fmt.Errorf("WinGet requires a stable release tag")
	}
	user, _, err := api.Users.Get(ctx, "")
	if err != nil {
		return "", fmt.Errorf("authenticate the WinGet bot: %w", err)
	}
	if user.GetLogin() != wingetBot {
		return "", fmt.Errorf("WINGET_PAT must belong to %s", wingetBot)
	}
	version := o.Tag[1:]
	branch := wingetBot + "/bifroest-" + version
	head := wingetFork + ":" + branch
	title := "Update: " + wingetPackage + " to " + version

	pulls, _, err := api.PullRequests.List(ctx, wingetUpstream, wingetCatalog, &github.PullRequestListOptions{
		State: "all", Head: head, Base: wingetBase,
	})
	if err != nil {
		return "", fmt.Errorf("find existing WinGet pull requests: %w", err)
	}
	for _, pr := range pulls {
		if pr.GetState() == "open" || !pr.GetMergedAt().IsZero() {
			return "WinGet PR already submitted: " + pr.GetHTMLURL(), nil
		}
	}

	upstreamBase, err := wingetMaster(ctx, api, wingetUpstream)
	if err != nil {
		return "", err
	}
	published, err := wingetCatalogHasVersion(ctx, api, upstreamBase, version)
	if err != nil {
		return "", err
	}
	if published {
		return fmt.Sprintf("%s %s is already present in the WinGet catalog.", wingetPackage, version), nil
	}
	if len(pulls) != 0 {
		return "", fmt.Errorf("the WinGet PR for %s was closed without merging; review it before retrying", head)
	}

	query := fmt.Sprintf(`repo:%s/%s is:pr is:open "%s" "%s" in:title`, wingetUpstream, wingetCatalog, wingetPackage, version)
	search, _, err := api.Search.Issues(ctx, query, nil)
	if err != nil {
		return "", fmt.Errorf("check for duplicate WinGet pull requests: %w", err)
	}
	for _, pr := range search.Issues {
		if pr.GetTitle() == title || pr.GetTitle() == "New package: "+wingetPackage+" version "+version {
			return "WinGet PR already submitted: " + pr.GetHTMLURL(), nil
		}
	}

	entries, err := o.entries(version)
	if err != nil {
		return "", err
	}
	ref := "heads/" + branch
	existing, resp, err := api.Git.GetRef(ctx, wingetFork, wingetCatalog, ref)
	switch {
	case err == nil:
		if err := verifyWingetBranch(ctx, api, upstreamBase, head, existing.GetObject().GetSHA(), entries); err != nil {
			return "", err
		}
	case resp != nil && resp.StatusCode == http.StatusNotFound:
		forkBase, err := syncWingetFork(ctx, api, upstreamBase)
		if err != nil {
			return "", err
		}
		if forkBase != upstreamBase {
			// Upstream may have published this version while we were syncing.
			published, err := wingetCatalogHasVersion(ctx, api, forkBase, version)
			if err != nil {
				return "", err
			}
			if published {
				return fmt.Sprintf("%s %s is already present in the WinGet catalog.", wingetPackage, version), nil
			}
		}
		if err := createWingetBranch(ctx, api, forkBase, ref, title, entries); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("look up WinGet branch: %w", err)
	}

	body := fmt.Sprintf(`## 📖 Description

Updates [%s to %s](https://github.com/%s/releases/tag/%s) using the official x64 and ARM64 WiX MSI installers.

The manifests were checked against schema %s, the release SHA-256 values and the published MSI metadata on Linux. No local Windows installation test was performed by this workflow.

%s

## 📦 Manifest Checklist

- [x] Checked for duplicate pull requests.
- [x] This PR only modifies one package version.
- [ ] Validated with the Windows WinGet client.
- [ ] Tested installation on Windows.
- [x] Manifest conforms to the WinGet schema.
`, wingetPackage, version, wingetRepository, o.Tag, wingetSchemaVersion, wingetSmokeTest)
	pr, _, err := api.PullRequests.Create(ctx, wingetUpstream, wingetCatalog, &github.NewPullRequest{
		Title: github.String(title), Head: github.String(head), Base: github.String(wingetBase), Body: github.String(body),
	})
	if err != nil {
		return "", fmt.Errorf("open WinGet PR: %w", err)
	}
	return "WinGet PR: " + pr.GetHTMLURL(), nil
}

func wingetMaster(ctx context.Context, api *github.Client, owner string) (string, error) {
	master, _, err := api.Git.GetRef(ctx, owner, wingetCatalog, "heads/"+wingetBase)
	if err != nil {
		return "", fmt.Errorf("resolve %s/%s:%s: %w", owner, wingetCatalog, wingetBase, err)
	}
	base := master.GetObject().GetSHA()
	if !wingetRevision.MatchString(base) {
		return "", fmt.Errorf("%s/%s:%s did not return a valid Git object ID", owner, wingetCatalog, wingetBase)
	}
	return base, nil
}

func wingetCatalogHasVersion(ctx context.Context, api *github.Client, base, version string) (bool, error) {
	_, versions, _, err := api.Repositories.GetContents(ctx, wingetUpstream, wingetCatalog, wingetPath,
		&github.RepositoryContentGetOptions{Ref: base})
	if err != nil {
		return false, fmt.Errorf("read %s in the WinGet catalog (the initial package PR must be merged): %w", wingetPackage, err)
	}
	for _, dir := range versions {
		if dir.GetType() == "dir" && dir.GetName() == version {
			return true, nil
		}
	}
	return false, nil
}

func syncWingetFork(ctx context.Context, api *github.Client, upstreamBase string) (string, error) {
	forkBase, err := wingetMaster(ctx, api, wingetFork)
	if err != nil {
		return "", err
	}
	if forkBase == upstreamBase {
		return forkBase, nil
	}
	status, err := compareWingetForkBase(ctx, api, forkBase)
	if err != nil {
		return "", err
	}
	if status == "identical" {
		return forkBase, nil
	}

	// Only sync an unmodified fork; never intentionally merge fork-only commits.
	result, _, err := api.Repositories.MergeUpstream(ctx, wingetFork, wingetCatalog,
		&github.RepoMergeUpstreamRequest{Branch: github.String(wingetBase)})
	if err != nil {
		return "", fmt.Errorf("sync WinGet fork %s/%s:%s: %w", wingetFork, wingetCatalog, wingetBase, err)
	}
	switch result.GetMergeType() {
	case "fast-forward", "none":
	default:
		return "", fmt.Errorf("unexpected WinGet fork sync result %q; check %s/%s:%s", result.GetMergeType(), wingetFork, wingetCatalog, wingetBase)
	}
	syncedBase, err := wingetMaster(ctx, api, wingetFork)
	if err != nil {
		return "", err
	}
	if syncedBase == forkBase {
		return "", fmt.Errorf("WinGet fork %s/%s:%s did not advance after sync", wingetFork, wingetCatalog, wingetBase)
	}
	if syncedBase != upstreamBase {
		if _, err := compareWingetForkBase(ctx, api, syncedBase); err != nil {
			return "", err
		}
	}
	return syncedBase, nil
}

func compareWingetForkBase(ctx context.Context, api *github.Client, forkBase string) (string, error) {
	diff, _, err := api.Repositories.CompareCommits(ctx, wingetUpstream, wingetCatalog, wingetBase, forkBase,
		&github.ListOptions{PerPage: 1})
	if err != nil {
		return "", fmt.Errorf("compare WinGet fork with upstream: %w", err)
	}
	switch status := diff.GetStatus(); status {
	case "identical", "behind":
		return status, nil
	default:
		return "", fmt.Errorf("WinGet fork %s/%s:%s is not a clean upstream ancestor (%s); reconcile it manually", wingetFork, wingetCatalog, wingetBase, status)
	}
}

func (o wingetSubmitOptions) entries(version string) ([]*github.TreeEntry, error) {
	var entries []*github.TreeEntry
	for _, manifest := range wingetManifests {
		raw, err := os.ReadFile(filepath.Join(o.Manifests, manifest.name))
		if err != nil {
			return nil, err
		}
		var metadata struct {
			Package string `yaml:"PackageIdentifier"`
			Version string `yaml:"PackageVersion"`
			Kind    string `yaml:"ManifestType"`
			Schema  string `yaml:"ManifestVersion"`
		}
		if err := yaml.Unmarshal(raw, &metadata); err != nil {
			return nil, fmt.Errorf("read prepared manifest %s: %w", manifest.name, err)
		}
		if metadata.Package != wingetPackage || metadata.Version != version ||
			metadata.Kind != manifest.kind || metadata.Schema != wingetSchemaVersion {
			return nil, fmt.Errorf("prepared manifest %s does not match the requested package version", manifest.name)
		}
		entries = append(entries, &github.TreeEntry{
			Path: github.String(wingetPath + "/" + version + "/" + manifest.name),
			Mode: github.String("100644"), Type: github.String("blob"), Content: github.String(string(raw)),
		})
	}
	return entries, nil
}

// Verify the branch after a partial submission without rewriting it or publishing
// somebody else's changes.
func verifyWingetBranch(ctx context.Context, api *github.Client, base, head, tip string, entries []*github.TreeEntry) error {
	if !wingetRevision.MatchString(tip) {
		return fmt.Errorf("invalid Git object ID for WinGet branch %s", head)
	}
	diff, _, err := api.Repositories.CompareCommits(ctx, wingetUpstream, wingetCatalog, base, head, nil)
	if err != nil {
		return fmt.Errorf("compare the existing WinGet branch: %w", err)
	}
	if diff.GetAheadBy() != 1 || len(diff.Files) != len(entries) {
		return fmt.Errorf("existing WinGet branch %s contains unexpected changes", head)
	}
	added := make(map[string]bool, len(diff.Files))
	for _, file := range diff.Files {
		added[file.GetFilename()] = file.GetStatus() == "added"
	}
	for _, entry := range entries {
		path := entry.GetPath()
		if !added[path] {
			return fmt.Errorf("existing WinGet branch %s does not add %s", head, path)
		}
		file, _, _, err := api.Repositories.GetContents(ctx, wingetFork, wingetCatalog, path,
			&github.RepositoryContentGetOptions{Ref: tip})
		if err != nil {
			return fmt.Errorf("read existing manifest %s: %w", path, err)
		}
		if file == nil {
			return fmt.Errorf("expected a manifest file at %s on WinGet branch %s", path, head)
		}
		content, err := file.GetContent()
		if err != nil {
			return fmt.Errorf("decode existing manifest %s: %w", path, err)
		}
		if content != entry.GetContent() {
			return fmt.Errorf("existing WinGet branch %s contains different manifests", head)
		}
	}
	return nil
}

func createWingetBranch(ctx context.Context, api *github.Client, base, ref, title string, entries []*github.TreeEntry) error {
	// Add only the prepared manifests to the synced fork tree.
	parent, _, err := api.Git.GetCommit(ctx, wingetFork, wingetCatalog, base)
	if err != nil {
		return fmt.Errorf("read the WinGet fork base commit: %w", err)
	}
	baseTree := parent.GetTree().GetSHA()
	if !wingetRevision.MatchString(baseTree) {
		return fmt.Errorf("invalid WinGet fork base tree")
	}
	tree, _, err := api.Git.CreateTree(ctx, wingetFork, wingetCatalog, baseTree, entries)
	if err != nil {
		return fmt.Errorf("create WinGet manifest tree: %w", err)
	}
	if !wingetRevision.MatchString(tree.GetSHA()) {
		return fmt.Errorf("invalid WinGet manifest tree")
	}
	bot := &github.CommitAuthor{Name: github.String(wingetBot), Email: github.String(wingetBotEmail)}
	commit, _, err := api.Git.CreateCommit(ctx, wingetFork, wingetCatalog, &github.Commit{
		Author: bot, Committer: bot, Message: github.String(title), Tree: &github.Tree{SHA: tree.SHA}, Parents: []*github.Commit{{SHA: github.String(base)}},
	}, nil)
	if err != nil {
		return fmt.Errorf("commit WinGet manifests: %w", err)
	}
	if !wingetRevision.MatchString(commit.GetSHA()) {
		return fmt.Errorf("invalid WinGet manifest commit")
	}
	_, _, err = api.Git.CreateRef(ctx, wingetFork, wingetCatalog, &github.Reference{
		Ref: github.String("refs/" + ref), Object: &github.GitObject{SHA: commit.SHA},
	})
	if err != nil {
		return fmt.Errorf("create WinGet release branch: %w", err)
	}
	return nil
}
