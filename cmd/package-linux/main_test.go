package main

import (
	"errors"
	"io/fs"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestInvalidStagingRequestsFailWithoutBuilding(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--edition=extended"}, {"--binary=x", "--output=y", "--arch=unknown", "--edition=generic"},
		{"--publish"}, {"--binary=x", "--output=y", "--arch=amd64", "--edition=extended", "extra"},
		{"--binary=x", "--output=y", "--arch=amd64", "--edition=extended", "--pam-family=../suse"},
	} {
		if err := run(args); err == nil {
			t.Fatal(args)
		}
	}
}

func TestReviewedNativePAMFamiliesReachSnapshotValidation(t *testing.T) {
	for _, family := range []string{"redhat", "suse"} {
		root := t.TempDir()
		err := run([]string{"--root", root, "--binary", filepath.Join(root, "bifroest"),
			"--output", filepath.Join(root, "payload"), "--arch", "amd64", "--edition", "extended",
			"--pam-family", family})
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("reviewed PAM family %s was rejected before snapshot validation: %v", family, err)
		}
	}
}

func TestNativeOnlyExtendedTargetsReachSnapshotValidation(t *testing.T) {
	for _, arch := range []string{"riscv64", "ppc64le", "s390x"} {
		t.Run(arch, func(t *testing.T) {
			root := t.TempDir()
			err := run([]string{"--root", root, "--binary", filepath.Join(root, "bifroest"),
				"--output", filepath.Join(root, "payload"), "--arch", arch, "--edition", "extended"})
			if !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("native target was rejected before checking its source snapshot: %v", err)
			}
		})
	}
}

func TestStagerDoesNotImportProductOrReleaseTrees(t *testing.T) {
	raw, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"/cmd/build", "/pkg/cli", "go-containerregistry", "k8s.io/", "/internal/build/signing"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatal(forbidden)
		}
	}
}
