package net

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoopbackHTTPOrigins(t *testing.T) {
	for _, tc := range []struct{ input, expected string }{
		{"localhost:8080", "http://localhost:8080"},
		{"127.0.0.1:080", "http://127.0.0.1"},
		{"[::1]:443", "http://[::1]:443"},
		{"LOCALHOST:008081", "http://localhost:8081"},
	} {
		actual, err := CanonicalLoopbackHTTPOrigin(tc.input)
		require.NoError(t, err)
		require.Equal(t, tc.expected, actual)
	}
	for _, host := range []string{"example.org", "localhost.example.org", "localhost.", "127.1", "127.0.0.2", "2130706433", "0.0.0.0", "192.168.1.1", "[::ffff:127.0.0.1]", "[::1%lo]", "localhost:0", "user@localhost"} {
		_, err := CanonicalLoopbackHTTPOrigin(host)
		require.Error(t, err, host)
	}
	for _, raw := range []string{"http://127.0.0.1:8080", "http://localhost", "http://[::1]:8080"} {
		value, err := url.Parse(raw)
		require.NoError(t, err)
		require.True(t, IsLoopbackHTTPURL(value))
	}
}
