package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestInvalidStagingRequestsFailWithoutBuilding(t *testing.T) {
	for _, args := range [][]string{
		{}, {"--edition=extended"}, {"--binary=x", "--output=y", "--arch=unknown", "--edition=generic"},
		{"--publish"}, {"--binary=x", "--output=y", "--arch=amd64", "--edition=extended", "extra"},
	} {
		if err := run(args); err == nil {
			t.Fatal(args)
		}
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
