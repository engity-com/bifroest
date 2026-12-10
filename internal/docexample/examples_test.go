package docexample

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTitledCodeBlock(t *testing.T) {
	const markdown = "1. Example:\n\n    ```yaml {title=\"Example values\"}\n    parent:\n      child: true\n    ```\n\n```yaml {title=\"Other\"}\nother: true\n```\n"
	for _, lineEnding := range []string{"\n", "\r\n"} {
		source := strings.ReplaceAll(markdown, "\n", lineEnding)
		block, ok := TitledCodeBlock(source, "yaml", "Example values")
		require.True(t, ok)
		require.Equal(t, "parent:\n  child: true\n", block)
	}
	_, ok := TitledCodeBlock(markdown, "yaml", "Example")
	require.False(t, ok)
	_, ok = TitledCodeBlock("```yaml {title=\"Unclosed\"}\nkey: value\n", "yaml", "Unclosed")
	require.False(t, ok)
}
