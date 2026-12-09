//go:build !windows && !darwin && !linux

package service

import (
	cli "github.com/echocat/cli4g"

	"github.com/engity-com/bifroest/pkg/sys"
)

func CreateCommands(sys.Version) []cli.CommandRequirementLike { return nil }
