package service

import (
	"github.com/engity-com/bifroest/pkg/management/protocol"
	"github.com/engity-com/bifroest/pkg/metadatacache"
	"github.com/engity-com/bifroest/pkg/recording"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestOperationalRecordingPageChecksOnlyItsVisibleTwentyAndVerifyAllIsExplicit(t *testing.T) {
	svc, handler, _, token := managementWebFixture(t)
	started := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for index := 1; index <= 25; index++ {
		catalogRecordingWithContext(t, svc, "default", index, started, "overview-fixture", recording.CastStatusCompleted)
	}
	stats := &recording.CatalogReadStats{}
	ctx := recording.WithCatalogReadStats(t.Context(), stats)
	request, err := (protocol.ReadRequest{Operation: protocol.ListRecordings, Auditlog: "default", Flow: "overview-fixture"}).Normalize()
	require.NoError(t, err)
	actor := webTestAccess(t, svc, token, "Work").auth
	page, err := svc.managementRecordingPage(ctx, request, actor)
	require.NoError(t, err)
	require.Len(t, page.Items, 20)
	require.EqualValues(t, 25, stats.MetadataReads.Load())
	require.EqualValues(t, 20, stats.ContentReads.Load())
	require.NotEmpty(t, page.Next)
	request.After = page.Next
	page, err = svc.managementRecordingPage(ctx, request, actor)
	require.NoError(t, err)
	require.Len(t, page.Items, 5)
	expectedMetadata := 25
	if !metadatacache.FileStampReuse {
		expectedMetadata = 50
	}
	require.EqualValues(t, expectedMetadata, stats.MetadataReads.Load(), "only supported file-version observations may reuse the index")
	require.EqualValues(t, 25, stats.ContentReads.Load(), "only each displayed page is fully verified")
	before := stats.ContentReads.Load()
	verification, err := svc.managementVerifyRecordings(ctx, protocol.ReadRequest{Operation: protocol.VerifyRecordings, Auditlog: "default"})
	require.NoError(t, err)
	require.EqualValues(t, 25, verification.Checked)
	require.EqualValues(t, 25, stats.ContentReads.Load()-before)
	for _, route := range []string{"recordings/verify", "audit-events/list"} {
		forced := forcedManagementWebLogin(t, svc, handler, "flow ls")
		code, _, _ := managementWebRead(t, handler, forced, route, map[string]string{"auditlog": "default"})
		require.Equal(t, 403, code)
	}
}
