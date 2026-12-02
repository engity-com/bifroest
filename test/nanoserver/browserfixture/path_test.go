package browserfixture

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSFTPPath(t *testing.T) {
	for _, test := range []struct{ native, wire string }{
		{`C:\Users\fixture\control.txt`, "/C:/Users/fixture/control.txt"},
		{`C:\ProgramData\fixture with spaces\control.txt`, "/C:/ProgramData/fixture with spaces/control.txt"},
		{"D:/fixture/control.txt", "/D:/fixture/control.txt"},
		{"/C:/fixture/control.txt", "/C:/fixture/control.txt"},
		{"control.txt", "control.txt"},
	} {
		t.Run(test.native, func(t *testing.T) {
			require.Equal(t, test.wire, SFTPPath(test.native))
		})
	}
}
