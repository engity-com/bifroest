//go:build !darwin

package service

import "github.com/engity-com/bifroest/pkg/cli/common"

func CreateSetupCommands() []common.InternalCommand { return nil }
