package environment

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/authorization"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/sys"
	"github.com/engity-com/bifroest/pkg/template"
	"github.com/engity-com/bifroest/pkg/terminal"
)

func TestApplyTaskEnvironmentSshClientEnvironment(t *testing.T) {
	ctx, cancel := newSshTestContext()
	defer cancel()
	forced := "configured command"
	policy := func(source string) configuration.ClientVariablePolicy {
		return configuration.NewClientVariablePolicy(template.MustNewBool(source))
	}
	fullClient := sys.EnvVars{"TERM": "xterm", "COLORTERM": "truecolor", "NO_COLOR": "", "LANG": "C", "CLIENT_HINT": "client", "LC_TIME": "C"}
	for _, test := range []struct {
		name               string
		targetOs           sys.Os
		forced             bool
		taskType           TaskType
		allowed            configuration.ClientVariablePolicy
		environmentAllowed configuration.ClientVariablePolicy
		want               sys.EnvVars
		wantErr            string
	}{
		{name: "default", targetOs: sys.OsLinux, forced: true, want: sys.EnvVars{"TERM": "xterm", "COLORTERM": "truecolor", "NO_COLOR": "", "LANG": "C"}},
		{name: "override", targetOs: sys.OsLinux, forced: true, allowed: policy(`{{ eq .name "CLIENT_HINT" }}`), want: sys.EnvVars{"CLIENT_HINT": "client"}},
		{name: "false override", targetOs: sys.OsLinux, forced: true, allowed: policy("false"), want: sys.EnvVars{}},
		{name: "windows names are presented uppercase", targetOs: sys.OsWindows, forced: true, allowed: policy(`{{ eq .name "LANG" }}`), want: sys.EnvVars{"lang": "default"}},
		{name: "linux names are presented as sent", targetOs: sys.OsLinux, forced: true, allowed: policy(`{{ eq .name "lang" }}`), want: sys.EnvVars{}},
		{name: "unrestricted shell ignores override", targetOs: sys.OsLinux, allowed: policy("false"), want: fullClient},
		{name: "sftp without forced command is unchanged", targetOs: sys.OsLinux, taskType: TaskTypeSftp, allowed: policy("false"), want: fullClient},
		{name: "other subsystems are unchanged", targetOs: sys.OsLinux, taskType: TaskTypeSubsystem, want: fullClient},
		{name: "environment blocks all client variables", targetOs: sys.OsLinux, environmentAllowed: policy("false"), want: sys.EnvVars{}},
		{name: "environment limits sftp", targetOs: sys.OsLinux, taskType: TaskTypeSftp, environmentAllowed: policy(`{{ eq .name "LANG" }}`), want: sys.EnvVars{"LANG": "C"}},
		{name: "forced command uses the intersection", targetOs: sys.OsLinux, forced: true, environmentAllowed: policy(`{{ has .name (list "LANG" "CLIENT_HINT") }}`), want: sys.EnvVars{"LANG": "C"}},
		{name: "forced command override cannot bypass environment", targetOs: sys.OsLinux, forced: true, allowed: policy("true"), environmentAllowed: policy(`{{ eq .name "LANG" }}`), want: sys.EnvVars{"LANG": "C"}},
		{name: "both policies see name value and task", targetOs: sys.OsLinux, forced: true, allowed: policy(`{{ eq .value "client" }}`), environmentAllowed: policy(`{{ hasPrefix .targetUser .name }}`), want: sys.EnvVars{"CLIENT_HINT": "client"}},
		{name: "false by value", targetOs: sys.OsLinux, environmentAllowed: policy(`{{ and (eq .name "LANG") (eq .value "denied") }}`), want: sys.EnvVars{}},
		{name: "template errors stop execution", targetOs: sys.OsLinux, forced: true, allowed: policy(`{{ fail "test" }}`), wantErr: "forcedCommandClientVariableAllowed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			ssh := newSshTestSession(ctx, forced, nil)
			ssh.environment = fullClient.Strings()
			if test.targetOs == sys.OsWindows {
				ssh.environment = append(ssh.environment, "lang=default")
			}
			auth := &sshTestAuthorization{environment: sys.EnvVars{"FROM_AUTH": "authorization"}}
			if test.forced {
				auth.policy = &authorization.AuthorizedKeyPolicy{ForcedCommand: &forced}
				ssh.hasOriginalCommand = true
				ssh.originalCommand = "requested command"
				ssh.environment = append(ssh.environment, "SSH_ORIGINAL_COMMAND=client")
			}
			task := &clientEnvironmentSshTask{
				sshTestTask: &sshTestTask{
					context: ctx, session: &forcedCommandEnvironmentSshSession{ssh}, authorization: auth, taskType: test.taskType,
					environmentVariables: configuration.EnvironmentVariables{"FROM_CONFIG": template.MustNewString("configuration")},
					targetUser:           "CLIENT",
				},
				allowed: test.allowed, environmentAllowed: test.environmentAllowed,
			}
			got := sys.EnvVars{"FROM_BASE": "base"}
			err := applyTaskEnvironment(&got, test.targetOs, task)
			if test.wantErr != "" {
				require.ErrorContains(t, err, test.wantErr)
				require.Equal(t, sys.EnvVars{"FROM_BASE": "base"}, got)
				return
			}
			require.NoError(t, err)
			want := test.want.Clone()
			want.Set("FROM_BASE", "base", "FROM_KEY", "key", "FROM_AUTH", "authorization", "FROM_CONFIG", "configuration")
			if test.forced {
				want.Set("SSH_ORIGINAL_COMMAND", "requested command")
			}
			require.Equal(t, want, got)
		})
	}
}

func TestApplyTaskEnvironmentForcedCommandNeutralTerminal(t *testing.T) {
	base := newNeutralTerminalTask(t, "configured command", nil)
	forced := "configured command"
	base.auth = &sshTestAuthorization{policy: &authorization.AuthorizedKeyPolicy{ForcedCommand: &forced}}
	task := &forcedCommandEnvironmentTerminalTask{
		neutralTerminalTask: base,
		source: &forcedCommandEnvironmentStream{Stream: base.stream, entries: []string{
			"TERM=xterm", "LANG=C", "CLIENT_HINT=client", "LANG_SUFFIX=other", "TERM=invalid\x00value",
		}},
	}
	got := sys.EnvVars{}
	require.NoError(t, applyTaskEnvironment(&got, sys.OsLinux, task))
	require.Equal(t, sys.EnvVars{"TERM": "xterm", "LANG": "C"}, got)
}

type clientEnvironmentSshTask struct {
	*sshTestTask
	allowed            configuration.ClientVariablePolicy
	environmentAllowed configuration.ClientVariablePolicy
}

func (this *clientEnvironmentSshTask) ForcedCommandClientVariableAllowed() configuration.ClientVariablePolicy {
	return this.allowed
}

func (this *clientEnvironmentSshTask) ClientVariableAllowed() configuration.ClientVariablePolicy {
	return this.environmentAllowed
}

type forcedCommandEnvironmentSshSession struct{ *sshTestSession }

func (this *forcedCommandEnvironmentSshSession) ClientEnvironment() []string { return this.Environ() }
func (*forcedCommandEnvironmentSshSession) AuthorizedKeyEnvironment() sys.EnvVars {
	return sys.EnvVars{"FROM_KEY": "key"}
}

type forcedCommandEnvironmentTerminalTask struct {
	*neutralTerminalTask
	source terminal.Stream
}

func (this *forcedCommandEnvironmentTerminalTask) Terminal() terminal.Stream { return this.source }

type forcedCommandEnvironmentStream struct {
	terminal.Stream
	entries []string
}

func (this *forcedCommandEnvironmentStream) Environ() []string { return this.entries }
