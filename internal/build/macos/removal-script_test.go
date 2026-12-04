// SPDX-License-Identifier: Apache-2.0

package macos

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRemovalScriptValidatesScopeAndTrustedFilesBeforeDispatchWithoutRemovingAnything(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script fixtures")
	}
	raw, err := os.ReadFile("../../../contrib/packages/macos/remove/postinstall")
	require.NoError(t, err)
	for _, name := range []string{
		"system", "user", "offline-system-volume", "root-home-scope", "missing-inventory",
		"symlinked-directory", "symlinked-wrapper", "wrong-owner", "writable-binary", "acl-on-wrapper", "nonexecutable-wrapper",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			program := filepath.Join(root, "Library", "Engity", "Bifroest")
			require.NoError(t, os.MkdirAll(program, 0755))
			wrapper := filepath.Join(program, "uninstall")
			binary := filepath.Join(program, "bifroest")
			inventory := filepath.Join(program, "package-files.json")
			// These fixtures do not uninstall anything. The binary must never
			// be invoked directly, and the installed wrapper only records dispatch.
			require.NoError(t, os.WriteFile(binary, []byte("#!/bin/sh\nexit 91\n"), 0755))
			require.NoError(t, os.WriteFile(wrapper, []byte("#!/bin/sh\nprintf '%s\\n' installed-wrapper > \"$REMOVAL_TEST_LOG\"\n"), 0755))
			require.NoError(t, os.WriteFile(inventory, []byte("[]"), 0644))
			require.NoError(t, os.WriteFile(filepath.Join(program, "custom.txt"), []byte("preserved"), 0644))
			uid, target, volume := "0", "/", "/"
			var badOwner, badMode, badACL string
			switch name {
			case "user":
				uid, target = "501", root
			case "offline-system-volume":
				volume = "/Volumes/NotTheRunningSystem"
			case "root-home-scope":
				target = "/Users/another-user"
			case "missing-inventory":
				require.NoError(t, os.Remove(inventory))
			case "symlinked-directory":
				require.NoError(t, os.Rename(program, program+".saved"))
				require.NoError(t, os.Symlink(program+".saved", program))
			case "symlinked-wrapper":
				require.NoError(t, os.Rename(wrapper, wrapper+".saved"))
				require.NoError(t, os.Symlink(wrapper+".saved", wrapper))
			case "wrong-owner":
				badOwner = program
			case "writable-binary":
				badMode = binary
			case "acl-on-wrapper":
				badACL = wrapper
			case "nonexecutable-wrapper":
				require.NoError(t, os.Chmod(wrapper, 0644))
			}
			tools := t.TempDir()
			for tool, content := range map[string]string{
				"id": `printf '%s\n' "$REMOVAL_TEST_UID"`,
				"stat": `case "$2" in
  '%u') if [ "$3" = "$REMOVAL_BAD_OWNER" ]; then echo 999; else echo "$REMOVAL_TEST_UID"; fi ;;
  '%Lp') if [ "$3" = "$REMOVAL_BAD_MODE" ]; then echo 777; else echo 755; fi ;;
  *) exit 92 ;;
esac`,
				"ls": `if [ "$2" = "$REMOVAL_BAD_ACL" ]; then echo 'drwxr-xr-x+'; else echo 'drwxr-xr-x'; fi`,
			} {
				require.NoError(t, os.WriteFile(filepath.Join(tools, tool), []byte("#!/bin/sh\n"+content+"\n"), 0755))
			}
			// Redirect only the filesystem root and metadata probes in this
			// test copy. Original domain checks run before the redirection.
			// No command can inspect or remove an actual Mac installation.
			script := strings.NewReplacer(
				"/usr/bin/id", filepath.Join(tools, "id"),
				"/usr/bin/stat", filepath.Join(tools, "stat"),
				"/bin/ls", filepath.Join(tools, "ls"),
				"\ncheck_path() {", "\nroot='"+root+"'\n\ncheck_path() {",
			).Replace(string(raw))
			file := filepath.Join(tools, "postinstall")
			require.NoError(t, os.WriteFile(file, []byte(script), 0755))
			logFile := filepath.Join(tools, "dispatch")
			command := exec.CommandContext(t.Context(), "/bin/sh", file, "fixture.pkg", target, volume)
			command.Env = append(os.Environ(),
				"REMOVAL_TEST_LOG="+logFile, "REMOVAL_TEST_UID="+uid,
				"REMOVAL_BAD_OWNER="+badOwner, "REMOVAL_BAD_MODE="+badMode, "REMOVAL_BAD_ACL="+badACL)
			output, err := command.CombinedOutput()
			if name == "system" || name == "user" {
				require.NoError(t, err, string(output))
				dispatched, err := os.ReadFile(logFile)
				require.NoError(t, err)
				require.Equal(t, "installed-wrapper\n", string(dispatched))
			} else {
				require.Error(t, err, "unsafe uninstall must not dispatch")
				require.NoFileExists(t, logFile, string(output))
			}
			content, err := os.ReadFile(filepath.Join(program, "custom.txt"))
			require.NoError(t, err)
			require.Equal(t, "preserved", string(content))
		})
	}
}
