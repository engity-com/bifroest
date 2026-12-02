package browserfixture

import "strings"

// SFTPPath converts a native Windows drive path to the absolute slash form
// expected by the SFTP server. C:/... without the initial slash is relative in
// the SFTP protocol and would be appended to the user's working directory.
func SFTPPath(path string) string {
	path = strings.ReplaceAll(path, `\`, "/")
	if len(path) >= 3 && path[1] == ':' && path[2] == '/' {
		return "/" + path
	}
	return path
}
