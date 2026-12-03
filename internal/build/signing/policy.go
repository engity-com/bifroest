// SPDX-License-Identifier: Apache-2.0

// Package signing contains the shared, platform-independent signing policy.
package signing

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Masterminds/semver/v3"
)

const Label = "ci:package-sign"

var ErrNotAllowed = errors.New("signing not authorized")

// Allowed is deliberately pure: workflows transport its result, not a second
// implementation of the policy. Signing checks the event again before use.
func Allowed(event, repository string, raw []byte) error {
	var data struct {
		Action      string `json:"action"`
		PullRequest struct {
			Draft bool `json:"draft"`
			Head  struct {
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"head"`
			Labels []struct {
				Name string `json:"name"`
			} `json:"labels"`
		} `json:"pull_request"`
		Release struct {
			Tag   string `json:"tag_name"`
			Draft bool   `json:"draft"`
		} `json:"release"`
		Inputs struct {
			Version string `json:"version"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return err
	}
	switch event {
	case "release":
		if data.Action == "published" && !data.Release.Draft {
			if _, err := semver.StrictNewVersion(strings.TrimPrefix(data.Release.Tag, "v")); err == nil {
				return nil
			}
		}
	case "workflow_dispatch":
		// The release workflow independently requires an already-published release.
		if _, err := semver.StrictNewVersion(strings.TrimPrefix(data.Inputs.Version, "v")); err == nil {
			return nil
		}
	case "pull_request":
		if repository != "" && data.PullRequest.Head.Repo.FullName == repository && !data.PullRequest.Draft {
			for _, label := range data.PullRequest.Labels {
				if label.Name == Label {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("%w: requires a published release or a non-draft same-repository PR labeled %s", ErrNotAllowed, Label)
}

func ValidateCI() error {
	raw, err := os.ReadFile(os.Getenv("GITHUB_EVENT_PATH"))
	if err != nil {
		return err
	}
	return Allowed(os.Getenv("GITHUB_EVENT_NAME"), os.Getenv("GITHUB_REPOSITORY"), raw)
}

// CIRequest is used once during environment evaluation. Missing authorization is
// normal for ordinary PRs; malformed/missing event data is an actual error.
func CIRequest() (bool, error) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return false, nil
	}
	err := ValidateCI()
	if errors.Is(err, ErrNotAllowed) {
		return false, nil
	}
	return err == nil, err
}
