//go:build !skip_generic_tests

package service

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/audit"
	"github.com/engity-com/bifroest/pkg/cli/transport"
	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/management/access"
	"github.com/engity-com/bifroest/pkg/recording"
)

// These portable policy/format matrices complement the native transport and
// filesystem tests, which remain available with skip_generic_tests.
func TestManagementAccessSSHRecursiveAndTemplateMatrix(t *testing.T) {
	for _, test := range []struct {
		name, source                          string
		metrics, flows, sessions, credentials bool
	}{
		{"default", "", true, true, true, false},
		{"all", "true", true, true, true, true},
		{"none", "false", false, false, false, false},
		{"empty", "{}", false, false, false, false},
		{"metrics group", "metrics: true", true, false, false, false},
		{"metrics leaf", "metrics: {read: true}", true, false, false, false},
		{"sessions group", "sessions: true", false, false, true, false},
		{"root template", `'{{ eq .authorization.entry.name "restricted-key-user" }}'`, true, true, true, true},
		{"leaf template", `metrics: {read: '{{ eq .connection.transport "ssh" }}'}`, true, false, false, false},
		{"invalid unrelated", "metrics: true\nsessions: '{{ fail \"PRIVATE-CLAIM\" }}'", true, false, false, false},
		{"invalid root", `'{{ print "PRIVATE-CLAIM" }}'`, false, false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var policy access.Policy
			if test.source != "" {
				policy = managementTestPolicy(t, test.source)
			}
			server := newAuthorizedKeysTestServerWithConfiguration(t, "", nil, func(conf *configuration.Configuration) {
				conf.Flows[0].Environment.V = &configuration.EnvironmentManagement{Access: policy}
			})
			client := server.mustDial(t)
			for _, query := range []struct {
				args       []string
				allowed    bool
				permission access.Permission
			}{
				{[]string{"metrics", "show", "bifroest_connections_active"}, test.metrics, access.MetricsRead},
				{[]string{"flow", "ls"}, test.flows, access.FlowsRead},
				{[]string{"session", "ls"}, test.sessions, access.SessionsRead},
			} {
				formats := []string{"table", "json", "yaml", "cbor", "wire"}
				if query.permission == access.MetricsRead {
					formats = []string{"table", "json", "openmetrics", "wire"}
				}
				for _, format := range formats {
					channel, err := client.NewSession()
					require.NoError(t, err)
					var stderr bytes.Buffer
					channel.Stderr = &stderr
					command := strings.Join(query.args, " ") + " --format=" + format
					if format == "wire" {
						encoded, err := transport.EncodeWireRequest(query.args)
						require.NoError(t, err)
						channel.Stdin = bytes.NewReader(encoded)
						command = transport.WireCommand
					}
					content, err := channel.Output(command)
					_ = channel.Close()
					if query.allowed {
						require.NoError(t, err, stderr.String())
					} else {
						require.Error(t, err)
						require.Empty(t, content)
						require.Contains(t, stderr.String(), "management access denied: "+string(query.permission))
					}
					require.NotContains(t, stderr.String(), "PRIVATE-CLAIM")
				}
			}
			if test.flows {
				channel, err := client.NewSession()
				require.NoError(t, err)
				output, err := channel.Output("flow show restricted-key --format=yaml")
				require.NoError(t, err)
				require.Equal(t, test.credentials, bytes.Contains(output, []byte("ssh-ed25519")))
			}
		})
	}
}

func TestManagementAccessHTTPAndWebSocketReadMatrix(t *testing.T) {
	for _, selected := range access.Permissions() {
		t.Run(string(selected), func(t *testing.T) {
			policy := access.Constant(false).WithConstant(selected, true)
			fixture := newWebSocketFixture(t, nil, func(conf *configuration.Configuration) {
				conf.Flows[0].Environment.V = &configuration.EnvironmentManagement{Access: policy}
			})
			token := fixture.login(t)
			socket := managementChannelDial(t, fixture, token, false)
			ready := webSocketStatus(t, socket)
			require.JSONEq(t, fmt.Sprintf("[%q]", selected), string(ready["capabilities"]))
			for index, query := range []struct {
				route      string
				fields     map[string]string
				permission access.Permission
			}{
				{"flows/list", nil, access.FlowsRead}, {"sessions/list", map[string]string{"state": "all"}, access.SessionsRead},
				{"auditlogs/list", nil, access.AuditlogsRead}, {"audit-events/list", map[string]string{"auditlog": "default"}, access.AuditlogsEvents},
				{"recordings/list", map[string]string{"auditlog": "default"}, access.RecordingsRead},
				{"recordings/verify", map[string]string{"auditlog": "default"}, access.RecordingsVerify},
				{"version/show", map[string]string{"long": "false"}, access.VersionRead},
			} {
				code, _, body := managementWebRead(t, fixture.svc.web, token, query.route, query.fields)
				if selected != query.permission {
					require.Equal(t, 403, code, body)
				} else {
					require.Equal(t, 200, code, body)
				}
				delete(query.fields, "slug")
				code, data := managementChannelRead(t, socket, fmt.Sprint(index+1), query.route, query.fields)
				if selected != query.permission {
					require.Equal(t, 403, code, string(data))
				} else {
					require.Equal(t, 200, code, string(data))
				}
			}
		})
	}
}

func TestRecordingSessionScopeSelectsTheWholeDatasetAndDoesNotBecomeAQueryHint(t *testing.T) {
	svc, handler, _, token := managementWebFixture(t)
	for index := 1; index <= 25; index++ {
		catalogRecordingWithContext(t, svc, "default", index, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), "history", recording.CastStatusCompleted)
	}
	code, all, body := managementWebRead(t, handler, token, "recordings/list", map[string]string{"auditlog": "default", "flow": "history"})
	require.Equal(t, 200, code, body)
	require.Len(t, all.Recordings.Items, 20)
	chosen := all.Recordings.Items[0]
	code, filtered, body := managementWebRead(t, handler, token, "recordings/list", map[string]string{"auditlog": "default", "flow": "history", "sessionId": chosen.SessionID, "filterField": "sessionId", "filterOperator": "equals", "filterValue": chosen.SessionID})
	require.Equal(t, 200, code, body)
	require.Len(t, filtered.Recordings.Items, 1)
	require.Equal(t, chosen.ID, filtered.Recordings.Items[0].ID)
	code, empty, body := managementWebRead(t, handler, token, "recordings/list", map[string]string{"auditlog": "default", "flow": "different", "sessionId": chosen.SessionID})
	require.Equal(t, 200, code, body)
	require.Empty(t, empty.Recordings.Items)
	code, _, _ = managementWebRead(t, handler, token, "recordings/list", map[string]string{"auditlog": "default", "flow": "history", "sessionId": chosen.SessionID, "after": all.Recordings.Next})
	require.Equal(t, 400, code, "a session scope must not reuse an unscoped cursor")
}

func TestForcedManagementSessionReadIntersectsFiltersAndWithholdsExtraMetadata(t *testing.T) {
	svc, handler, recorder, manager, _, target := managementActionFixture(t)
	_, err := svc.sessions.Create(t.Context(), "other", associationAdapterRemote("bob"), nil)
	require.NoError(t, err)
	second, err := svc.sessions.Create(t.Context(), target.Flow(), associationAdapterRemote("bob"), nil)
	require.NoError(t, err)
	_, err = svc.sessions.Create(t.Context(), target.Flow(), associationAdapterRemote("alice"), nil)
	require.NoError(t, err)
	for _, format := range []string{"table", "json", "yaml", "cbor"} {
		t.Run(format, func(t *testing.T) {
			token := forcedManagementWebLogin(t, svc, handler, "session ls --flow=worker --user=bob --state=all --format="+format)
			code, _, _ := managementWebRead(t, handler, token, "sessions/list", map[string]string{"state": "active"})
			require.Equal(t, 403, code, "an additional active predicate must not reveal the withheld/exact validity deadline")
			var ids []string
			after := ""
			for range 2 {
				code, result, body := managementWebRead(t, handler, token, "sessions/list", map[string]string{"state": "all", "limit": "1", "after": after})
				require.Equal(t, 200, code, body)
				require.Len(t, result.Sessions.Items, 1)
				item := result.Sessions.Items[0]
				ids = append(ids, item.ID)
				require.Equal(t, "worker", item.Flow)
				require.Equal(t, "bob", item.User)
				require.Nil(t, item.Owner)
				require.True(t, item.PolicyLimited)
				if format == "table" {
					require.Empty(t, item.Remote)
					require.Nil(t, item.ValidUntil)
					require.Nil(t, item.LastAccessed)
				} else {
					require.NotEmpty(t, item.Remote)
				}
				after = result.Sessions.Next
			}
			require.ElementsMatch(t, []string{target.Id().String(), second.Id().String()}, ids)
			require.Empty(t, after)
			code, result, body := managementWebRead(t, handler, token, "sessions/list", map[string]string{"state": "all", "flow": "other"})
			require.Equal(t, 200, code, body)
			require.Empty(t, result.Sessions.Items)
			code, result, body = managementWebRead(t, handler, token, "sessions/list", map[string]string{"state": "all", "user": "alice"})
			require.Equal(t, 200, code, body)
			require.Empty(t, result.Sessions.Items)
			code, _, _ = managementWebRead(t, handler, token, "flows/list", nil)
			require.Equal(t, 403, code)
			code, _, _ = managementWebRead(t, handler, token, "sessions/show", map[string]string{"flow": "worker", "id": target.Id().String()})
			require.Equal(t, 403, code)
			require.Equal(t, 403, managementActionRequest(handler, token, "prepare", map[string]string{"action": "dispose", "flow": "worker", "id": target.Id().String()}).Code)
		})
	}
	code, result, body := managementWebRead(t, handler, manager, "sessions/list", map[string]string{"state": "all", "flow": "worker", "user": "bob"})
	require.Equal(t, 200, code, body)
	for _, item := range result.Sessions.Items {
		if item.ID == target.Id().String() {
			require.NotNil(t, item.Owner)
			require.False(t, item.PolicyLimited)
		}
	}
	starts := auditEventsNamed(recorder.eventsSnapshot(), audit.EventNameSessionTaskStarted)
	found := false
	for _, event := range starts {
		if event.ForcedCommand != nil && *event.ForcedCommand {
			found = true
		}
	}
	require.True(t, found, "structured forced reads must be recorded as forced, not unrestricted tasks")
}

func TestForcedManagementAuditReadPagesWithoutCliAndCannotCrossOperation(t *testing.T) {
	for _, format := range []string{"table", "json", "yaml", "cbor"} {
		t.Run(format, func(t *testing.T) {
			svc, handler, recorder, _ := managementWebFixture(t, func(conf *configuration.Configuration) {
				management := conf.Flows[0].Environment.V.(*configuration.EnvironmentManagement)
				setManagementTestDownloads(management, true)
				setManagementTestCredentials(management, true)
			})
			svc.managementApplication = nil
			addForcedAuditSummaries(svc)
			id := catalogRecording(t, svc, "default", 1)
			token := forcedManagementWebLogin(t, svc, handler, "audit ls --format="+format)
			var names []string
			after := ""
			for _, size := range []int{20, 2} {
				code, result, body := managementWebRead(t, handler, token, "auditlogs/list", map[string]string{"after": after})
				require.Equal(t, 200, code, body)
				require.Len(t, result.Auditlogs.Items, size)
				for _, row := range result.Auditlogs.Items {
					names = append(names, row.Name)
					if row.Name != "default" {
						require.True(t, row.Enabled)
						require.False(t, row.RecordingEnabled)
						require.True(t, row.Encrypted)
					}
				}
				after = result.Auditlogs.Next
				for _, secret := range []string{token, "private", "identityFile", "directory", "recipient file", "plain:correct", `"owner"`, `"producerId"`} {
					require.NotContains(t, body, secret)
				}
			}
			require.Empty(t, after)
			require.Len(t, names, 22)
			require.Equal(t, "audit00", names[0])
			require.Equal(t, "audit20", names[20])
			require.Equal(t, "default", names[21])
			for route, fields := range map[string]map[string]string{
				"flows/list": {}, "sessions/list": {"state": "all"},
				"sessions/show":   {"flow": "work", "id": id.String()},
				"recordings/list": {"auditlog": "default"},
			} {
				code, _, body := managementWebRead(t, handler, token, route, fields)
				require.Equal(t, 403, code, route+body)
			}
			for _, action := range []string{"disconnect", "dispose"} {
				require.Equal(t, 403, managementActionRequest(handler, token, "prepare", map[string]string{"action": action, "flow": "work", "id": id.String()}).Code)
			}
			for _, kind := range []string{"recording", "audit"} {
				fields := map[string]string{"auditlog": "default"}
				if kind == "recording" {
					fields["id"] = id.String()
				}
				require.Equal(t, 403, artifactWebRequest(handler, token, kind, fields).Code, "the configured transfer right does not remove a forced read ceiling")
			}
			code, _, _ := managementWebRead(t, handler, token, "auditlogs/list", map[string]string{"includingCredentials": "true"})
			require.Equal(t, 400, code)
			starts := auditEventsNamed(recorder.eventsSnapshot(), audit.EventNameSessionTaskStarted)
			require.Len(t, starts, 2, "denied cross-operation requests must not start a driver execution")
			for _, event := range starts {
				require.NotNil(t, event.ForcedCommand)
				require.True(t, *event.ForcedCommand)
			}
			require.Len(t, auditEventsNamed(recorder.eventsSnapshot(), audit.EventNameSessionTaskCompleted), 2)
			// Real recording lifecycle still belongs to each successful metadata read.
			require.Len(t, auditEventsNamed(recorder.eventsSnapshot(), audit.EventNameSessionRecordingCompleted), 3)
			recorder.setErrorBeforeRecordForName(audit.EventNameSessionTaskCompleted, errors.New("private forced audit completion failure"))
			code, _, body := managementWebRead(t, handler, token, "auditlogs/list", nil)
			require.Equal(t, 503, code, body)
			require.NotContains(t, body, `"items"`)
			require.NotContains(t, body, "private forced")
		})
	}
}

func TestAuditOverviewPreservesTransferPolicyPrivateProjectionAndFlowScope(t *testing.T) {
	svc, handler, _, token := managementWebFixture(t, func(conf *configuration.Configuration) {
		setManagementTestDownloads(conf.Flows[0].Environment.V.(*configuration.EnvironmentManagement), true)
	})
	flow := svc.Configuration.Flows[0].Name
	// The execution fixture replaces flow auditing with an in-memory observer;
	// this overview test needs the actual persisted native journal.
	svc.flowAuditRecorders[flow] = svc.auditRecorders[svc.Configuration.Flows[0].Auditlog]
	for index := 0; index < 25; index++ {
		require.NoError(t, svc.recordFlowAudit(t.Context(), flow, audit.Event{Name: audit.EventNameSessionTaskCompleted, Domain: audit.EventDomainSession, Outcome: audit.EventOutcomeSuccess, Flow: flow.String(), Reason: audit.EventReasonDisconnected}))
	}
	code, page, body := managementWebRead(t, handler, token, "audit-events/list", map[string]string{"auditlog": "default"})
	require.Equal(t, 200, code, body)
	require.NotNil(t, page.AuditEventSource)
	require.Equal(t, "server-overview", page.AuditEventSource.Verification)
	require.Len(t, page.AuditEvents.Items, 20)
	require.NotEmpty(t, page.AuditEvents.Next)
	for _, row := range page.AuditEvents.Items {
		require.NotContains(t, row.Event, "flow")
		require.NotContains(t, row.Event, "reason")
	}
	code, next, body := managementWebRead(t, handler, token, "audit-events/list", map[string]string{"auditlog": "default", "after": page.AuditEvents.Next})
	require.Equal(t, 200, code, body)
	require.NotEmpty(t, next.AuditEvents.Items)
	code, private, body := managementWebRead(t, handler, token, "audit-events/list", map[string]string{"auditlog": "default", "flow": flow.String(), "sensitive": "true"})
	require.Equal(t, 200, code, body)
	require.NotEmpty(t, private.AuditEvents.Items)
	for _, row := range private.AuditEvents.Items {
		require.Equal(t, flow.String(), row.Event["flow"])
	}
	id := private.AuditEvents.Items[0].ID
	code, detail, body := managementWebRead(t, handler, token, "audit-events/list", map[string]string{"auditlog": "default", "id": id, "flow": flow.String()})
	require.Equal(t, 200, code, body)
	require.Len(t, detail.AuditEvents.Items, 1)
	code, empty, body := managementWebRead(t, handler, token, "audit-events/list", map[string]string{"auditlog": "default", "id": id, "flow": "other"})
	require.Equal(t, 200, code, body)
	require.Empty(t, empty.AuditEvents.Items)
	code, _, _ = managementWebRead(t, handler, token, "audit-events/list", map[string]string{"auditlog": "default", "after": page.AuditEvents.Next, "sensitive": "true"})
	require.Equal(t, 400, code)
	_, deniedHandler, _, deniedToken := managementWebFixture(t)
	code, _, _ = managementWebRead(t, deniedHandler, deniedToken, "audit-events/list", map[string]string{"auditlog": "default"})
	require.Equal(t, 200, code)
	code, _, _ = managementWebRead(t, deniedHandler, deniedToken, "audit-events/list", map[string]string{"auditlog": "default", "sensitive": "true"})
	require.Equal(t, 403, code)
}
