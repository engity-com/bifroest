package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/engity-com/bifroest/pkg/configuration"
	"github.com/stretchr/testify/require"
)

type managementDeadlineGate struct {
	*httptest.ResponseRecorder
	entered, release chan struct{}
	returned         atomic.Bool
	late             atomic.Bool
	calls            atomic.Int32
}

func (w *managementDeadlineGate) SetWriteDeadline(time.Time) error {
	w.calls.Add(1)
	close(w.entered)
	<-w.release
	// HTTP/2 releases its response writer state as soon as the handler returns.
	w.late.Store(w.returned.Load())
	return nil
}

func TestManagementHTTPHandlerFinishWaitsForInFlightCloseDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	writer := &managementDeadlineGate{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{})}
	transport := &managementHTTPConnection{webLoginConnection: &webLoginConnection{ctx: ctx, cancel: cancel}, controller: http.NewResponseController(writer)}
	transport.setWriting(true)
	closed := make(chan error, 1)
	go func() { closed <- transport.Close() }()
	<-writer.entered

	// The watcher may already have exited while another Close winner is
	// still in the transport. Waiting for conn.done alone is not a barrier.
	conn := &terminalConnection{done: make(chan struct{})}
	conn.closed.Store(true)
	close(conn.done)
	finished := make(chan struct{})
	go func() {
		transport.finish(conn)
		writer.returned.Store(true)
		close(finished)
	}()
	select {
	case <-finished:
		t.Error("handler returned before its in-flight deadline call finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(writer.release)
	require.NoError(t, <-closed)
	<-finished
	require.False(t, writer.late.Load(), "deadline call used a released response writer")
	require.NoError(t, transport.Close())
	require.EqualValues(t, 1, writer.calls.Load(), "late Close must not touch the response writer")
}

func TestManagementHTTPHandlerFinishPreservesNormalResponseDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	writer := &managementWriteBudgetResponse{ResponseWriter: httptest.NewRecorder()}
	deadline := time.Now().Add(20 * time.Second)
	require.NoError(t, writer.SetWriteDeadline(deadline))
	transport := &managementHTTPConnection{webLoginConnection: &webLoginConnection{ctx: ctx, cancel: cancel}, controller: http.NewResponseController(writer)}
	transport.setWriting(true)
	conn := &terminalConnection{done: make(chan struct{})}
	conn.closed.Store(true)
	close(conn.done)
	transport.finish(conn)
	require.NoError(t, transport.Close())
	require.Equal(t, deadline, writer.deadline, "normal handler cleanup must not interrupt final HTTP framing")
}

type managementBlockedResponse struct {
	http.ResponseWriter
	block            string
	entered, release chan struct{}
	signal, unblock  sync.Once
}

func (w *managementBlockedResponse) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() && !deadline.After(time.Now()) {
		w.unblock.Do(func() { close(w.release) })
	}
	return nil
}

func (w *managementBlockedResponse) wait() error {
	w.signal.Do(func() { close(w.entered) })
	<-w.release
	return os.ErrDeadlineExceeded
}

func (w *managementBlockedResponse) Write(data []byte) (int, error) {
	if w.block == "write" {
		return 0, w.wait()
	}
	return w.ResponseWriter.Write(data)
}

func (w *managementBlockedResponse) FlushError() error {
	if w.block == "flush" {
		return w.wait()
	}
	return nil
}

func TestManagementHTTPRevocationInterruptsBlockedResponse(t *testing.T) {
	for _, route := range []string{"flows/list", "artifacts/recording", "sessions/prepare", "sessions/confirm"} {
		for _, block := range []string{"write", "flush"} {
			t.Run(route+"/"+block, func(t *testing.T) {
				var svc *service
				var handler http.Handler
				var token string
				fields := map[string]string{"slug": "Work"}
				switch route {
				case "sessions/prepare", "sessions/confirm":
					var targetFields map[string]string
					service, actionHandler, _, manager, _, target := managementActionFixture(t)
					svc, handler, token = service, actionHandler, manager
					if route == "sessions/prepare" {
						targetFields = map[string]string{"flow": target.Flow().String(), "id": target.Id().String(), "action": "disconnect"}
					} else {
						prepared := prepareManagementAction(t, handler, token, "disconnect", target)
						targetFields = map[string]string{"confirmationToken": prepared.ConfirmationToken}
					}
					for key, value := range targetFields {
						fields[key] = value
					}
				default:
					svc, handler, _, token = managementWebFixture(t, func(conf *configuration.Configuration) {
						setManagementTestDownloads(conf.Flows[0].Environment.V.(*configuration.EnvironmentManagement), true)
					})
					if route == "artifacts/recording" {
						code, _, body := managementWebRead(t, handler, token, "flows/list", nil)
						require.Equal(t, 200, code, body)
						ids, err := svc.recordingRepositories["default"].native.ListSealed(t.Context())
						require.NoError(t, err)
						require.Len(t, ids, 1)
						fields["auditlog"], fields["id"] = "default", ids[0].String()
					}
				}
				writer := &managementBlockedResponse{block: block, entered: make(chan struct{}), release: make(chan struct{})}
				defer writer.unblock.Do(func() { close(writer.release) })
				wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					writer.ResponseWriter = w
					handler.ServeHTTP(writer, r)
				})
				data, err := json.Marshal(fields)
				require.NoError(t, err)
				finished := make(chan struct{})
				go func() {
					webTestRequest(wrapped, "POST", "app.example.org", webAPI+"management/"+route, string(data), token)
					close(finished)
				}()
				select {
				case <-writer.entered:
				case <-time.After(2 * time.Second):
					t.Fatal("management response did not reach blocked " + block)
				}
				access := webTestAccess(t, svc, token, "Work")
				revoked := make(chan error, 1)
				go func() { revoked <- svc.sessionConnections.revoke(access.auth.Flow(), access.auth.FindSession().Id()) }()
				select {
				case err := <-revoked:
					require.NoError(t, err)
				case <-time.After(2 * time.Second):
					t.Fatal("revocation could not interrupt blocked " + block)
				}
				select {
				case <-finished:
				case <-time.After(2 * time.Second):
					t.Fatal("management handler did not finish after revocation")
				}
			})
		}
	}
}
