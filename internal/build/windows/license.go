// SPDX-License-Identifier: Apache-2.0

package windows

import (
	"fmt"
	"strings"
	"unicode/utf16"
)

func LicenseRTF(text string) []byte {
	var result strings.Builder
	result.WriteString(`{\rtf1\ansi\ansicpg1252\deff0{\fonttbl{\f0 Consolas;}}\viewkind4\uc1\pard\sa0\sb0\f0\fs16 `)
	for _, char := range strings.ReplaceAll(text, "\r\n", "\n") {
		switch char {
		case '\\', '{', '}':
			result.WriteByte('\\')
			result.WriteRune(char)
		case '\n':
			result.WriteString("\\par\n")
		case '\t':
			result.WriteString(`\tab `)
		default:
			if char > 127 {
				for _, unit := range utf16.Encode([]rune{char}) {
					fmt.Fprintf(&result, `\u%d?`, int16(unit))
				}
			} else {
				result.WriteRune(char)
			}
		}
	}
	result.WriteByte('}')
	return []byte(result.String())
}
