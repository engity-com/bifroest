package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/engity-com/bifroest/pkg/common"
	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"

	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/engity-com/bifroest/pkg/environment"
	"github.com/engity-com/bifroest/pkg/session"
	"github.com/engity-com/bifroest/pkg/template"
)

func TestWebKeepAliveIsPrivateAndRenderedWithAuthenticatedSession(t *testing.T) {
	_, handler, _ := webTestFixture(t, func(conf *configuration.Configuration) {
		conf.Flows[0].Http.KeepAlive = template.MustNewEnforceable[template.Duration](`{{if .session}}{{if eq .authentication.principal "alice"}}!10s{{else}}20s{{end}}{{else}}PRIVATE_INVALID{{end}}`)
	})
	discovery := webTestRequest(handler, http.MethodGet, "app.example.org", "/Work", "", "")
	require.NotContains(t, discovery.Body.String(), "keepAlive")
	denied := webTestPassword(handler, "alice", "wrong", "Work")
	require.Equal(t, http.StatusUnauthorized, denied.Code)
	require.NotContains(t, denied.Body.String(), "keepAlive")
	response := webTestPassword(handler, "alice", "correct", "Work")
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body struct {
		KeepAlive webKeepAlive `json:"keepAlive"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	require.Equal(t, webKeepAlive{Interval: "10s", Locked: true}, body.KeepAlive)
	require.NotContains(t, response.Body.String(), "PRIVATE_INVALID")
}

func keepAliveTestStream(t *testing.T, fixture *webSocketFixture, token string) *webTerminalStream {
	t.Helper()
	access := webTestAccess(t, fixture.svc, token, "Work")
	access.mutex.Lock()
	children := make([]*terminalConnection, 0, len(access.children))
	for child := range access.children {
		children = append(children, child)
	}
	access.mutex.Unlock()
	require.Len(t, children, 1)
	return children[0].terminalTransport.(*webAccessTransport).terminalTransport.(*webTerminalStream)
}

func TestWebSocketKeepAliveShorteningRequiresRealPongWithoutExtendingOldDeadline(t *testing.T) {
	for _, responds := range []bool{true, false} {
		t.Run(fmt.Sprint(responds), func(t *testing.T) {
			fixture := newWebSocketFixture(t, func(task environment.TerminalTask) (int, error) {
				<-task.Context().Done()
				return -1, task.Context().Err()
			}, func(conf *configuration.Configuration) {
				conf.Flows[0].Http.KeepAlive = template.MustNewEnforceable[template.Duration]("5m")
			})
			token := fixture.login(t)
			conn := fixture.dial(t)
			require.NoError(t, conn.WriteJSON(webSocketOpen(token)))
			requireWebSocketReady(t, conn)
			stream := keepAliveTestStream(t, fixture, token)
			// Reproduce a long interval's silent first minute without sleeping a
			// minute. The new 45s window would already be in the past.
			stream.pingMutex.Lock()
			stream.lastPong = time.Now().Add(-time.Minute)
			stream.pingMutex.Unlock()
			if !responds {
				require.NoError(t, stream.socket.SetReadDeadline(time.Now().Add(250*time.Millisecond)))
			}
			pings := 0
			conn.SetPingHandler(func(nonce string) error {
				pings++
				if !responds {
					return nil
				}
				return conn.WriteControl(websocket.PongMessage, []byte(nonce), time.Now().Add(time.Second))
			})
			start := time.Now()
			require.NoError(t, conn.WriteJSON(map[string]string{"type": "keepalive", "interval": "1s", "requestId": "1"}))
			if responds {
				ack := webSocketStatus(t, conn)
				require.Equal(t, `"keepalive"`, string(ack["type"]))
				require.GreaterOrEqual(t, pings, 1, "an actual matched nonce proves liveness before shortening")
				stream.pingMutex.Lock()
				interval := stream.pingInterval
				stream.pingMutex.Unlock()
				require.Equal(t, time.Second, interval)
			} else {
				_, _, err := conn.ReadMessage()
				require.Error(t, err)
				require.GreaterOrEqual(t, pings, 1)
				require.Less(t, time.Since(start), time.Second, "a settings request cannot extend an unproven peer's previous deadline")
			}
		})
	}
}

type keepAlivePreparationRepository struct {
	*executionTestRepository
	released <-chan struct{}
}

func (this *keepAlivePreparationRepository) Ensure(request environment.Request) (environment.Environment, error) {
	select {
	case <-this.released:
		return this.executionTestRepository.Ensure(request)
	case <-request.Context().Done():
		return nil, request.Context().Err()
	}
}

func TestWebSocketKeepAliveReevaluatesLockedFlowAndUsesNoNewExecution(t *testing.T) {
	const started = "KEEPALIVE_EXECUTION_STARTED"
	var executions atomic.Int32
	fixture := newWebSocketFixture(t, func(task environment.TerminalTask) (int, error) {
		executions.Add(1)
		if _, err := task.Terminal().Write([]byte(started)); err != nil {
			return -1, err
		}
		<-task.Context().Done()
		return -1, task.Context().Err()
	})
	// ready and settings acknowledgements precede the execution driver's
	// potentially slower audit/recording/environment preparation.
	released := make(chan struct{})
	release := sync.OnceFunc(func() { close(released) })
	t.Cleanup(release)
	fixture.svc.environments = &keepAlivePreparationRepository{
		executionTestRepository: fixture.svc.environments.(*executionTestRepository),
		released:                released,
	}
	token := fixture.login(t)
	// Change after authentication: a historical editable UI policy is not an
	// authority to override the current authenticated flow policy.
	fixture.svc.Configuration.Flows[0].Http.KeepAlive = template.MustNewEnforceable[template.Duration]("!10s")
	conn := fixture.dial(t)
	open := webSocketOpen(token)
	open["keepAlive"] = "1s"
	require.NoError(t, conn.WriteJSON(open))
	ready := webSocketStatus(t, conn)
	require.Equal(t, `"ready"`, string(ready["type"]))
	var policy webKeepAlive
	require.NoError(t, json.Unmarshal(ready["keepAlive"], &policy))
	require.Equal(t, webKeepAlive{Interval: "10s", Locked: true}, policy)
	require.NoError(t, conn.WriteJSON(map[string]string{"type": "keepalive", "interval": "1s", "requestId": "1"}))
	ack := webSocketStatus(t, conn)
	require.Equal(t, `"keepalive"`, string(ack["type"]))
	require.Equal(t, `"1"`, string(ack["requestId"]))
	require.NoError(t, json.Unmarshal(ack["keepAlive"], &policy))
	require.Equal(t, webKeepAlive{Interval: "10s", Locked: true}, policy)
	require.Zero(t, executions.Load(), "ready and a keepalive acknowledgement are not proof of a started execution")
	release()
	// Read real backend output before counting executions. Keep the existing
	// WebSocket read deadline and the final exact-count assertion unchanged.
	var output strings.Builder
	for !strings.Contains(output.String(), started) {
		kind, data, err := conn.ReadMessage()
		require.NoError(t, err)
		require.Equal(t, websocket.BinaryMessage, kind, "%s", data)
		require.Greater(t, len(data), 1)
		require.LessOrEqual(t, data[0], byte(1))
		if data[0] == 0 {
			output.Write(data[1:])
		}
	}
	// Updating settings on the now-running execution must not create another.
	require.NoError(t, conn.WriteJSON(map[string]string{"type": "keepalive", "interval": "1s", "requestId": "2"}))
	ack = webSocketStatus(t, conn)
	require.Equal(t, `"keepalive"`, string(ack["type"]))
	require.Equal(t, `"2"`, string(ack["requestId"]))
	require.NoError(t, json.Unmarshal(ack["keepAlive"], &policy))
	require.Equal(t, webKeepAlive{Interval: "10s", Locked: true}, policy)
	access := webTestAccess(t, fixture.svc, token, "Work")
	access.mutex.Lock()
	children := make([]*terminalConnection, 0, len(access.children))
	for current := range access.children {
		children = append(children, current)
	}
	access.mutex.Unlock()
	require.Len(t, children, 1)
	child := children[0]
	stream := child.terminalTransport.(*webAccessTransport).terminalTransport.(*webTerminalStream)
	stream.pingMutex.Lock()
	ping, pong := stream.pingInterval, stream.pongInterval
	stream.pingMutex.Unlock()
	require.Equal(t, 10*time.Second, ping)
	require.Equal(t, 45*time.Second, pong)
	require.Eventually(t, func() bool { return executions.Load() == 1 }, time.Second, time.Millisecond)
}

func TestWebSocketKeepAliveSettingsNeverRenewSessionIdle(t *testing.T) {
	const idleTimeout = time.Hour
	started := make(chan struct{})
	fixture := newWebSocketFixture(t, func(task environment.TerminalTask) (int, error) {
		close(started)
		<-task.Context().Done()
		return -1, task.Context().Err()
	}, func(conf *configuration.Configuration) {
		// Slow filesystem writes during login must not consume the idle window.
		conf.Session.V.(*configuration.SessionFs).IdleTimeout = common.DurationOf(idleTimeout)
		// The first settings request must shorten the pong window and wait for
		// a matched pong before acknowledging the change.
		conf.Flows[0].Http.KeepAlive = template.MustNewEnforceable[template.Duration]("5m")
	})
	token := fixture.login(t)
	conn := fixture.dial(t)
	require.NoError(t, conn.WriteJSON(webSocketOpen(token)))
	requireWebSocketReady(t, conn)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("terminal execution did not start")
	}
	// Execution admission is real activity. Observe the shared session deadline
	// only after that activity, then check it directly instead of racing expiry.
	sess := webTestAccess(t, fixture.svc, token, "Work").auth.FindSession()
	lease, err := sess.ConnectionInterceptor(t.Context())
	require.NoError(t, err)
	defer lease.Close()
	activity := lease.(session.ActivityInterceptor)
	before, result, err := activity.Check(t.Context())
	require.NoError(t, err)
	require.Equal(t, session.ConnectionInterceptorResultIdle, result)
	require.True(t, before.After(time.Now()))
	// Activity is recorded in milliseconds. Cross that boundary so an accidental
	// renewal cannot hide behind an unchanged timestamp.
	require.Eventually(t, func() bool {
		return time.Now().UnixMilli() > before.Add(-idleTimeout).UnixMilli()
	}, time.Second, time.Millisecond)
	pings := 0
	conn.SetPingHandler(func(nonce string) error {
		pings++
		return conn.WriteControl(websocket.PongMessage, []byte(nonce), time.Now().Add(time.Second))
	})
	for id := 1; id <= 3; id++ {
		require.NoError(t, conn.WriteJSON(map[string]string{"type": "keepalive", "interval": "1s", "requestId": fmt.Sprint(id)}))
		ack := webSocketStatus(t, conn)
		require.Equal(t, `"keepalive"`, string(ack["type"]))
		require.Equal(t, fmt.Sprintf("%q", fmt.Sprint(id)), string(ack["requestId"]))
		after, result, err := activity.Check(t.Context())
		require.NoError(t, err)
		require.Equal(t, session.ConnectionInterceptorResultIdle, result)
		require.Equal(t, before, after, "settings and pongs are not user activity")
	}
	require.GreaterOrEqual(t, pings, 1, "shortening keepalive must prove liveness with a real matched pong")
	// Positive control: the same session lease must still observe real activity.
	after, result, err := activity.OnActivity(t.Context())
	require.NoError(t, err)
	require.Equal(t, session.ConnectionInterceptorResultIdle, result)
	require.True(t, after.After(before), "real activity must extend the shared session idle deadline")
}
