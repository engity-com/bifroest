//go:build unix

package configuration

import "github.com/engity-com/bifroest/internal/pamprofile"

func validateAuthorizationLocalPamService(service string) error {
	return pamprofile.ValidateService(service)
}
