package bifroest

import "embed"

//go:embed docs/assets/downloads/*.svg
var downloadIcons embed.FS

// DownloadIcon reads a canonical documentation icon without requiring a source
// checkout at runtime.
func DownloadIcon(name string) ([]byte, error) {
	return downloadIcons.ReadFile("docs/assets/downloads/" + name)
}
