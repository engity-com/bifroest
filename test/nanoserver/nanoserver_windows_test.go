//go:build windows && nanoserver_integration

package nanoserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPinnedNanoServerLocalEnvironment(t *testing.T) {
	if os.Getenv("BIFROEST_TEST_NANOSERVER") != "1" {
		t.Skip("set BIFROEST_TEST_NANOSERVER=1 on a Windows-container Docker host")
	}
	isolation := os.Getenv("BIFROEST_TEST_NANOSERVER_ISOLATION")
	if isolation == "" {
		isolation = "hyperv"
	}
	if isolation != "hyperv" && isolation != "process" {
		t.Fatalf("unsupported Windows container isolation %q", isolation)
	}
	images, err := windowsContainerImagesFor(os.Getenv("BIFROEST_TEST_NANOSERVER_VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("pinned Windows container comparison: isolation=%s nano=%s servercore=%s", isolation, images.nano, images.serverCore)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate source checkout")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(source), "..", ".."))
	dir := t.TempDir()
	run := func(t *testing.T, workdir, name string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = workdir
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, output)
		}
		return string(output)
	}
	if got := strings.TrimSpace(run(t, root, "docker", "info", "--format", "{{.OSType}}")); got != "windows" {
		t.Fatalf("Nano Server integration requires a Windows Docker daemon, got %q", got)
	}
	binaries, err := filepath.Glob(filepath.Join(root, "var", "dist", "*", "bifroest-windows-amd64-generic.exe"))
	if err != nil || len(binaries) != 1 {
		t.Fatalf("expected exactly one native Windows binary from mise run build:go:binary, got %v: %v", binaries, err)
	}
	binarySource, err := os.Open(binaries[0])
	if err != nil {
		t.Fatal(err)
	}
	target, err := os.Create(filepath.Join(dir, "bifroest.exe"))
	if err != nil {
		_ = binarySource.Close()
		t.Fatal(err)
	}
	_, copyErr := io.Copy(target, binarySource)
	if err := errors.Join(copyErr, target.Close(), binarySource.Close()); err != nil {
		t.Fatal(err)
	}
	run(t, root, "go", "build", "-o", filepath.Join(dir, "s4u-probe.exe"), "./test/manual/s4u-probe")
	run(t, root, "go", "test", "-c", "-tags=nanoserver_integration", "-o", filepath.Join(dir, "environment.test.exe"), "./pkg/environment")
	run(t, root, "go", "test", "-c", "-o", filepath.Join(dir, "windowslocal.test.exe"), "./pkg/windowslocal")
	run(t, root, "go", "test", "-c", "-o", filepath.Join(dir, "conpty.test.exe"), "./internal/conpty")
	browserKey := prepareServerCoreBrowserKey(t, dir)
	buildImage := func(base, kind string) string {
		t.Helper()
		dockerfile := fmt.Sprintf("FROM %s\nUSER ContainerAdministrator\nWORKDIR C:/smoke\nCOPY bifroest.exe C:/smoke/bifroest.exe\nCOPY environment.test.exe C:/smoke/environment.test.exe\nCOPY s4u-probe.exe C:/smoke/s4u-probe.exe\nCOPY conpty.test.exe C:/smoke/conpty.test.exe\n", base)
		if kind == "servercore" {
			dockerfile += "COPY windowslocal.test.exe C:/smoke/windowslocal.test.exe\n"
			dockerfile += "COPY browser-authorized-key C:/smoke/browser-authorized-key\n"
			dockerfile += "RUN cmd /C \"echo bifroest-servercore-integration > C:/smoke/servercore-container.marker\"\n"
		}
		if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0600); err != nil {
			t.Fatal(err)
		}
		image := fmt.Sprintf("bifroest-%s-smoke:%d", kind, time.Now().UnixNano())
		run(t, root, "docker", "build", "--isolation="+isolation, "--tag", image, dir)
		t.Cleanup(func() {
			cmd := exec.Command("docker", "image", "rm", image)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("cannot remove temporary image %q: %v: %s", image, err, output)
			}
		})
		return image
	}
	dockerRun := func(t *testing.T, image string, extra []string, args ...string) string {
		t.Helper()
		container := fmt.Sprintf("bifroest-container-smoke-%d", time.Now().UnixNano())
		t.Cleanup(func() {
			cmd := exec.Command("docker", "container", "rm", "-f", container)
			if output, err := cmd.CombinedOutput(); err != nil && !strings.Contains(string(output), "No such container") {
				t.Logf("cannot remove temporary container %q: %v: %s", container, err, output)
			}
		})
		command := []string{"run", "--rm", "--name", container, "--isolation=" + isolation}
		command = append(command, extra...)
		command = append(command, image)
		command = append(command, args...)
		return run(t, root, "docker", command...)
	}
	nanoImage := buildImage(images.nano, "nanoserver")
	t.Run("nanoserver-protected-conpty-library", func(t *testing.T) {
		result := dockerRun(t, nanoImage, []string{"--user", "ContainerUser"}, `C:\smoke\conpty.test.exe`, "-test.run=^TestLibrary", "-test.v", "-test.timeout=30s")
		for _, name := range []string{"TestLibraryLoadsOnlyTheProtectedEmbeddedDLLAndCleansUp", "TestLibraryRejectsTamperedAndUnprotectedPayloads", "TestLibraryPreservesHRESULTFailuresAndPacksCoordByValue"} {
			if !strings.Contains(result, "--- PASS: "+name+" ") {
				t.Errorf("required Nano ConPTY library test %s did not pass:\n%s", name, result)
			}
		}
	})
	t.Run("nanoserver-bifroest-starts", func(t *testing.T) {
		result := dockerRun(t, nanoImage, []string{"--user", "ContainerUser"}, `C:\smoke\bifroest.exe`, "version")
		if strings.TrimSpace(result) == "" {
			t.Errorf("unexpected version output: %s", result)
		}
	})
	const smokeTests = "^(TestLocalNanoServerDLLExports|TestLocalConPTYRelayRoundTrip|TestLocalConPTYOutputReadKeepsEmptyMessagesDistinctFromEOF|TestLocalConPTYOutputPipeKeepsEmptyWritesAndBinaryOutput)$"
	t.Run("nanoserver-dlls-and-pipes", func(t *testing.T) {
		result := dockerRun(t, nanoImage, []string{"--user", "ContainerUser", "--env", "BIFROEST_TEST_NANOSERVER_IN_CONTAINER=1"},
			`C:\smoke\environment.test.exe`, "-test.run=^(TestLocalNanoServerDLLExports|TestLocalConPTYOutputReadKeepsEmptyMessagesDistinctFromEOF|TestLocalConPTYOutputPipeKeepsEmptyWritesAndBinaryOutput)$", "-test.v", "-test.timeout=90s")
		for _, name := range []string{"TestLocalNanoServerDLLExports", "TestLocalConPTYOutputReadKeepsEmptyMessagesDistinctFromEOF", "TestLocalConPTYOutputPipeKeepsEmptyWritesAndBinaryOutput"} {
			if !strings.Contains(result, "--- PASS: "+name+" ") {
				t.Errorf("required Nano DLL/pipe test %s did not pass:\n%s", name, result)
			}
		}
	})
	t.Run("nanoserver-dlls-and-conpty", func(t *testing.T) {
		extra := []string{"--user", "ContainerUser", "--env", "BIFROEST_TEST_NANOSERVER_IN_CONTAINER=1"}
		if os.Getenv("BIFROEST_TEST_CONPTY_CLIENT_PROGRESS") == "1" {
			extra = append(extra, "--env", "BIFROEST_TEST_CONPTY_CLIENT_PROGRESS=1")
		}
		result := dockerRun(t, nanoImage, extra,
			`C:\smoke\environment.test.exe`, "-test.run="+smokeTests, "-test.v", "-test.timeout=90s")
		for _, test := range []string{"TestLocalNanoServerDLLExports", "TestLocalConPTYRelayRoundTrip", "TestLocalConPTYOutputReadKeepsEmptyMessagesDistinctFromEOF", "TestLocalConPTYOutputPipeKeepsEmptyWritesAndBinaryOutput"} {
			if !strings.Contains(result, "--- PASS: "+test+" ") {
				t.Errorf("required container test %s did not pass:\n%s", test, result)
			}
		}
	})
	t.Run("nanoserver-local-sam-lifecycle", func(t *testing.T) {
		result := dockerRun(t, nanoImage, []string{"--user", "ContainerAdministrator", "--env", "BIFROEST_TEST_NANO_SAM_IN_CONTAINER=1"},
			`C:\smoke\environment.test.exe`, "-test.run=^TestLocalNanoServerSAMLifecycle$", "-test.v", "-test.timeout=90s")
		if !strings.Contains(result, "--- PASS: TestLocalNanoServerSAMLifecycle ") {
			t.Errorf("required Nano Server SAM lifecycle test did not pass:\n%s", result)
		}
	})
	serverCoreImage := buildImage(images.serverCore, "servercore")
	t.Run("servercore-fixture-apis", func(t *testing.T) {
		result := dockerRun(t, serverCoreImage, []string{"--user", "ContainerAdministrator", "--env", "BIFROEST_TEST_SERVERCORE_IN_CONTAINER=1"},
			`C:\smoke\environment.test.exe`, "-test.run=^TestLocalServerCoreAccountFixtureAPIs$", "-test.v")
		if !strings.Contains(result, "--- PASS: TestLocalServerCoreAccountFixtureAPIs ") {
			t.Errorf("required Server Core fixture API test did not pass:\n%s", result)
		}
	})
	t.Run("servercore-standard-token-default-dacl", func(t *testing.T) {
		result := dockerRun(t, serverCoreImage, []string{"--user", "ContainerAdministrator", "--env", "BIFROEST_TEST_SERVERCORE_IN_CONTAINER=1"},
			`C:\smoke\environment.test.exe`, "-test.run=^TestLocalStandardTokenDefaultDACLIntegration$", "-test.v", "-test.timeout=30s")
		if !strings.Contains(result, "--- PASS: TestLocalStandardTokenDefaultDACLIntegration ") {
			t.Fatalf("required restricted-token default DACL test did not pass:\n%s", result)
		}
		t.Log(result)
	})
	t.Run("servercore-s4u-and-local-pty", func(t *testing.T) {
		output := dockerRun(t, serverCoreImage, []string{"--user", "ContainerAdministrator", "--env", "BIFROEST_TEST_LOCAL_SAM_IN_CONTAINER=1", "--env", "BIFROEST_TEST_SERVERCORE_BROWSER_DIAGNOSTICS=1"},
			`C:\smoke\s4u-probe.exe`, "run-container-test", `C:\smoke\environment.test.exe`)
		start := strings.Index(output, "BROWSER_SYSTEM_DIAGNOSTICS_BEGIN")
		end := strings.Index(output, "BROWSER_SYSTEM_DIAGNOSTICS_END")
		if start < 0 || end < start {
			t.Fatalf("missing native System startup diagnostics: %s", output)
		}
		t.Log(output[start:end])
	})
	t.Run("servercore-native-browser", func(t *testing.T) {
		exerciseServerCoreBrowser(t, ctx, root, serverCoreImage, isolation, browserKey)
	})
	t.Run("servercore-native-privileges", func(t *testing.T) {
		exerciseServerCorePrivileges(t, ctx, root, serverCoreImage, isolation, browserKey)
	})
	t.Run("servercore-native-password-remember", func(t *testing.T) {
		exerciseServerCoreBrowserVariant(t, ctx, root, serverCoreImage, isolation, browserKey, true)
	})
	t.Run("servercore-native-password-policy", func(t *testing.T) {
		output := dockerRun(t, serverCoreImage, []string{"--user", "ContainerAdministrator", "--env", "BIFROEST_TEST_LOCAL_SAM_IN_CONTAINER=1", "--env", "BIFROEST_TEST_SERVERCORE_BROWSER=1"},
			`C:\smoke\s4u-probe.exe`, "run-container-policy-test", `C:\smoke\windowslocal.test.exe`)
		for _, name := range []string{"ordinary", "disabled", "account-expired", "outside-logon-hours", "wrong-workstation", "password-must-change", "network-logon-denied-direct", "network-logon-denied-via-group", "blank-password-not-required", "blank-password-required-flag", "actual-password-age-expiry", "actual-account-lockout"} {
			if !strings.Contains(output, "--- PASS: TestLocalSAMPasswordPolicyNativeMatrix/"+name+" ") {
				t.Fatalf("required native SAM policy reference %s did not pass: %s", name, output)
			}
		}
		if !strings.Contains(output, "--- PASS: TestLocalSAMDomainChangeMarkerObservation ") {
			t.Fatalf("required metadata observation did not execute: %s", output)
		}
		if !strings.Contains(output, "--- PASS: TestLocalSAMLogonUIBlankPasswordObservation ") {
			t.Fatalf("required local logon-UI observation did not execute: %s", output)
		}
		if !strings.Contains(output, "--- PASS: TestLocalSAMSystemContextIsolation ") {
			t.Fatalf("required native system/thread-context control did not execute: %s", output)
		}
		if !strings.Contains(output, "--- PASS: TestLocalSAMFreshGroupMembership ") {
			t.Fatalf("required fresh native group-membership control did not execute: %s", output)
		}
		if !strings.Contains(output, "--- PASS: TestLocalSAMContextBoundProfileDirectory ") {
			t.Fatalf("required context-bound profile lifecycle did not execute: %s", output)
		}
		if !strings.Contains(output, "--- PASS: TestLocalSAMPasswordAccountView ") {
			t.Fatalf("required fresh native password-account view did not execute: %s", output)
		}
		t.Log(output)
	})
}
