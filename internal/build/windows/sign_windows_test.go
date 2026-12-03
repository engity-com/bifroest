// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNativePublisherAndTimestampVerification(t *testing.T) {
	file := os.Getenv("BIFROEST_TEST_SIGNED_FILE")
	if file == "" {
		t.Skip("set BIFROEST_TEST_SIGNED_FILE to a trusted, embedded, timestamped signature (e.g. dotnet.exe); never signs anything")
	}
	err := verifySignature(file, "CN=deliberately-not-the-publisher")
	require.ErrorContains(t, err, "does not match configured", "trust/timestamp parsing must succeed before the deliberately wrong publisher is rejected")
}
