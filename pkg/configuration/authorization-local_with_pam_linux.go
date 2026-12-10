//go:build linux && cgo && !without_pam

package configuration

var defaultAuthorizationLocalPamService = "bifroest"

func (this AuthorizationLocal) FeatureFlags() []string {
	return []string{"local[pam]"}
}
