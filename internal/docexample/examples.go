// Package docexample extracts examples from the documentation sources for tests.
package docexample

import (
	"strconv"
	"strings"
)

// TitledCodeBlock reads a triple-backtick block with a Hugo title attribute.
// The fence can be indented in a list; indentation inside the example is kept.
func TitledCodeBlock(markdown, language, title string) (string, bool) {
	const fence = "```"
	opening := fence + language + " {title=" + strconv.Quote(title) + "}"
	lines := strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n")
	for i, line := range lines {
		trimmed := strings.TrimLeft(line, " \t")
		if strings.TrimRight(trimmed, " \t") != opening {
			continue
		}
		indent := line[:len(line)-len(trimmed)]
		var block strings.Builder
		for _, content := range lines[i+1:] {
			if strings.TrimRight(content, " \t") == indent+fence {
				return block.String(), true
			}
			block.WriteString(strings.TrimPrefix(content, indent))
			block.WriteByte('\n')
		}
		break
	}
	return "", false
}
