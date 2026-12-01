package service

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/engity-com/bifroest/pkg/configuration"
	managementaccess "github.com/engity-com/bifroest/pkg/management/access"
	"github.com/engity-com/bifroest/pkg/management/protocol"
	"github.com/engity-com/bifroest/pkg/recording"
)

func managementReadRequest(path string, values map[string]string) (protocol.ReadRequest, error) {
	request := protocol.ReadRequest{After: values["after"], Flow: values["flow"], User: values["user"], State: values["state"], ID: values["id"], Auditlog: values["auditlog"], Query: values["query"], Sort: values["sort"], SessionID: values["sessionId"]}
	_, field := values["filterField"]
	_, operator := values["filterOperator"]
	_, value := values["filterValue"]
	if field || operator || value {
		if !field || !operator || !value {
			return request, protocol.ErrRequest
		}
		request.GridFilter = &protocol.GridFilter{Field: values["filterField"], Operator: values["filterOperator"], Value: values["filterValue"]}
	}
	switch path {
	case webAPI + "management/version/show":
		request.Operation = protocol.ShowVersion
		request.VersionDetail = "long"
		if value, present := values["long"]; present {
			switch value {
			case "true":
			case "false":
				request.VersionDetail = "short"
			default:
				return request, protocol.ErrRequest
			}
		}
	case webAPI + "management/flows/list":
		request.Operation = protocol.ListFlows
	case webAPI + "management/sessions/list":
		request.Operation = protocol.ListSessions
	case webAPI + "management/sessions/show":
		request.Operation = protocol.ShowSession
	case webAPI + "management/auditlogs/list":
		request.Operation = protocol.ListAuditlogs
	case webAPI + "management/audit-events/list":
		request.Operation = protocol.ListAuditEvents
		if value, present := values["sensitive"]; present {
			if value != "true" && value != "false" {
				return request, protocol.ErrRequest
			}
			request.Sensitive = value == "true"
		}
	case webAPI + "management/recordings/verify":
		request.Operation = protocol.VerifyRecordings
	case webAPI + "management/recordings/list":
		request.Operation = protocol.ListRecordings
		request.Target, request.StartedFrom, request.StartedUntil = values["target"], values["startedFrom"], values["startedUntil"]
		request.Status, request.Sort = values["status"], values["sort"]
	default:
		return request, protocol.ErrRequest
	}
	if value, present := values["limit"]; present {
		number, err := strconv.Atoi(value)
		if err != nil || number < 1 || strconv.Itoa(number) != value {
			return request, protocol.ErrRequest
		}
		request.Limit = number
	}
	request, err := request.Normalize()
	if err != nil {
		return request, err
	}
	if request.Flow != "" {
		if err := configuration.FlowName(request.Flow).Validate(); err != nil {
			return request, protocol.ErrRequest
		}
	}
	return request, nil
}

func (this *webService) handleManagement(w http.ResponseWriter, r *http.Request, scope webScope, values map[string]string) {
	if r.URL.Path == webAPI+"management/artifacts/recordings" {
		this.handleManagementRecordingSource(w, r, scope, values)
		return
	}
	if r.URL.Path == webAPI+"management/artifacts/recording" || r.URL.Path == webAPI+"management/artifacts/audit" {
		this.handleManagementArtifact(w, r, scope, values)
		return
	}
	if r.URL.Path == webAPI+"management/sessions/prepare" || r.URL.Path == webAPI+"management/sessions/confirm" || r.URL.Path == webAPI+"management/sessions/cancel" {
		this.handleManagementAction(w, r, scope, values)
		return
	}
	request, err := managementReadRequest(r.URL.Path, values)
	if err != nil {
		webError(w, http.StatusBadRequest, "invalid structured management request")
		return
	}
	access, err := this.managementAccess(r, scope)
	if err != nil {
		webError(w, http.StatusUnauthorized, "web access denied")
		return
	}
	_, policyErr := managementReadCeiling(access.auth, request)
	if !this.service.isManagementFlow(access.auth.Flow()) || policyErr != nil {
		this.service.monitoring.deny(access.auth.Flow(), "management", "policy")
		webError(w, http.StatusForbidden, "structured management is not available for this authorization")
		return
	}
	conn, transport, err := this.managementConnection(w, r, scope, access)
	if err != nil {
		webError(w, http.StatusForbidden, "management connection denied")
		return
	}
	defer transport.finish(conn)
	if this.service.requireManagementConnection(r.Context(), conn, managementReadPermission(request)) != nil || request.Sensitive && this.service.requireManagementConnection(r.Context(), conn, managementaccess.AuditlogsDownload) != nil {
		this.service.monitoring.deny(access.auth.Flow(), "management", "policy")
		webError(w, http.StatusForbidden, "management read denied")
		return
	}
	if managementLongRead(r.URL.Path) {
		_ = transport.controller.SetWriteDeadline(time.Time{})
	}
	bindManagementProgress(conn, w)
	data, err := this.service.executeManagementRead(conn, request)
	// Removing an overall work deadline must not remove the bounded network
	// write budget, including generic errors after a failed/canceled read.
	_ = transport.controller.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if err != nil {
		if managementAccessDenied(err) {
			webError(w, http.StatusForbidden, "management read denied")
			return
		}
		if recording.IsNativeCatalogWarmup(err) {
			webJSONResponse(w, http.StatusServiceUnavailable, struct {
				Error string `json:"error"`
				Code  string `json:"code"`
			}{"recording catalog verification incomplete; refresh to continue", "recording-catalog-incomplete"})
			return
		}
		if request.Operation == protocol.ShowSession && managementOnlyNotFound(err) {
			webError(w, http.StatusNotFound, "management entity not found")
			return
		}
		webError(w, http.StatusServiceUnavailable, "management operation could not be confirmed")
		return
	}
	this.deliverManagement(w, conn, transport, data, 200)
}

func (this *webService) deliverManagement(w http.ResponseWriter, conn *terminalConnection, transport *managementHTTPConnection, data []byte, status int) {
	if conn.IsClosed() || conn.Lifetime().Err() != nil || conn.check(false) != nil {
		webError(w, http.StatusForbidden, "management access ended")
		return
	}
	transport.setWriting(true)
	_ = transport.controller.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if conn.IsClosed() || conn.Lifetime().Err() != nil {
		transport.setWriting(false)
		webError(w, http.StatusForbidden, "management access ended")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("X-Bifroest-Connection-Id", conn.Id().String())
	w.WriteHeader(status)
	if _, err := w.Write(data); err == nil {
		_ = transport.controller.Flush()
	}
	// Go may still finish its HTTP framing after handler return. A normal lease
	// close must not expire that write deadline; only concurrent revocation while
	// actively writing/flush-blocked interrupts the response.
	transport.setWriting(false)
}

type managementHTTPConnection struct {
	*webLoginConnection
	controller   *http.ResponseController
	writingMutex sync.Mutex
	writing      bool
}

func (this *managementHTTPConnection) setWriting(writing bool) {
	this.writingMutex.Lock()
	defer this.writingMutex.Unlock()
	this.writing = writing
}

func (this *managementHTTPConnection) finish(conn *terminalConnection) {
	// Join any in-flight Close deadline before the handler releases its writer.
	// conn.done only joins the watcher, not a concurrent transport Close winner.
	this.setWriting(false)
	_ = conn.Close()
	<-conn.done
}

func (this *managementHTTPConnection) Close() error {
	// Serialize deadline calls with the end of response delivery, never with
	// Write/Flush themselves: Close must still interrupt blocked network I/O.
	this.writingMutex.Lock()
	defer this.writingMutex.Unlock()
	// Normal operation ends only after response delivery. Revocation/cancel must
	// also unblock a slow HTTP/1 or HTTP/2 response, not just cancel Go work.
	if this.webLoginConnection.IsClosed() {
		return this.webLoginConnection.Close()
	}
	if this.writing {
		_ = this.controller.SetWriteDeadline(time.Now())
	}
	return this.webLoginConnection.Close()
}
