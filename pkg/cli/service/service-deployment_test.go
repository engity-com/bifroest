package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDarwinServiceDeploymentCommitsAssociationWithService(t *testing.T) {
	for _, test := range []struct {
		name          string
		before, after bool
	}{
		{"manual-to-package", false, true},
		{"package-reinstall", true, true},
		{"package-to-manual", true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			binary, marker := filepath.Join(directory, "service-binary"), filepath.Join(directory, "package-managed")
			writeDarwinServiceDeploymentFixture(t, binary, "old service")
			if test.before {
				writeDarwinServiceDeploymentFixture(t, marker, darwinPackageMarkerContents)
			}
			stagedBinary := binary + ".new"
			writeDarwinServiceDeploymentFixture(t, stagedBinary, "new service")
			deployment := darwinServiceDeployment{files: []darwinServiceDeploymentFile{
				{target: binary, staged: stagedBinary},
				{target: marker},
			}}
			if test.after {
				stagedMarker := marker + ".new"
				writeDarwinServiceDeploymentFixture(t, stagedMarker, darwinPackageMarkerContents)
				deployment.files[1].staged = stagedMarker
			}
			require.NoError(t, deployment.replace())
			requireDarwinServiceDeploymentFixture(t, binary, "new service")
			if test.after {
				requireDarwinServiceDeploymentFixture(t, marker, darwinPackageMarkerContents)
			} else {
				require.NoFileExists(t, marker)
			}
			deployment.commit()
			require.True(t, deployment.finished)
			requireNoDarwinServiceDeploymentBackups(t, directory)
		})
	}
}

func TestDarwinServiceDeploymentRestoresAssociationAfterFailure(t *testing.T) {
	for _, test := range []struct {
		name                                       string
		before, after, serviceExists, failOnMarker bool
	}{
		{"failed-first-package-install", false, true, false, false},
		{"failed-package-reinstall", true, true, true, false},
		{"failed-manual-takeover", true, false, true, false},
		{"failed-removal", true, false, true, false},
		{"failed-creating-marker", false, true, false, true},
		{"failed-replacing-marker", true, true, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			binary, marker := filepath.Join(directory, "service-binary"), filepath.Join(directory, "package-managed")
			if test.serviceExists {
				writeDarwinServiceDeploymentFixture(t, binary, "original service")
			}
			if test.before {
				writeDarwinServiceDeploymentFixture(t, marker, darwinPackageMarkerContents)
			}
			deployment := darwinServiceDeployment{files: []darwinServiceDeploymentFile{
				{target: binary},
				{target: marker},
				// Fail after changing both service and association.
				{target: filepath.Join(directory, "failure"), staged: filepath.Join(directory, "missing")},
			}}
			if test.name != "failed-removal" {
				staged := binary + ".new"
				writeDarwinServiceDeploymentFixture(t, staged, "new service")
				deployment.files[0].staged = staged
			}
			if test.after {
				staged := marker + ".new"
				if !test.failOnMarker {
					writeDarwinServiceDeploymentFixture(t, staged, darwinPackageMarkerContents)
				}
				deployment.files[1].staged = staged
			}
			require.Error(t, deployment.replace())
			require.NoError(t, deployment.restoreFiles())
			if test.serviceExists {
				requireDarwinServiceDeploymentFixture(t, binary, "original service")
			} else {
				require.NoFileExists(t, binary)
			}
			if test.before {
				requireDarwinServiceDeploymentFixture(t, marker, darwinPackageMarkerContents)
			} else {
				require.NoFileExists(t, marker)
			}
			require.NoFileExists(t, filepath.Join(directory, "failure"))
			requireNoDarwinServiceDeploymentBackups(t, directory)
		})
	}
}

func TestDarwinServiceRemovalPreservesProgramAndPersistentData(t *testing.T) {
	directory := t.TempDir()
	owned := []string{"service-binary", "service.plist", "package-managed"}
	preserved := []string{"bifroest", "configuration.yaml", "service-configuration", "host-key", "state", "stdout.log", "custom.txt"}
	var deployment darwinServiceDeployment
	for _, name := range owned {
		target := filepath.Join(directory, name)
		writeDarwinServiceDeploymentFixture(t, target, name)
		deployment.files = append(deployment.files, darwinServiceDeploymentFile{target: target})
	}
	for _, name := range preserved {
		writeDarwinServiceDeploymentFixture(t, filepath.Join(directory, name), name)
	}
	require.NoError(t, deployment.replace())
	deployment.commit()
	for _, name := range owned {
		require.NoFileExists(t, filepath.Join(directory, name))
	}
	for _, name := range preserved {
		requireDarwinServiceDeploymentFixture(t, filepath.Join(directory, name), name)
	}
	requireNoDarwinServiceDeploymentBackups(t, directory)
	// Repeating removal is harmless, including when the marker is already gone.
	repeated := darwinServiceDeployment{files: []darwinServiceDeploymentFile{
		{target: filepath.Join(directory, owned[0])},
		{target: filepath.Join(directory, owned[1])},
	}}
	require.NoError(t, repeated.replace())
	repeated.commit()
	requireNoDarwinServiceDeploymentBackups(t, directory)
}

func writeDarwinServiceDeploymentFixture(t *testing.T, path, contents string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(contents), 0600))
}

func requireDarwinServiceDeploymentFixture(t *testing.T, path, contents string) {
	t.Helper()
	actual, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, contents, string(actual))
}

func requireNoDarwinServiceDeploymentBackups(t *testing.T, directory string) {
	t.Helper()
	backups, err := filepath.Glob(filepath.Join(directory, "*.previous.*"))
	require.NoError(t, err)
	require.Empty(t, backups)
}
