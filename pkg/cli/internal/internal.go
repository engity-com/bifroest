package internal

import (
	cli "github.com/echocat/cli4g"

	"github.com/engity-com/bifroest/pkg/cli/common"
	"github.com/engity-com/bifroest/pkg/cli/service"
)

func CreateCommands() []cli.CommandRequirementLike {
	setup := service.CreateSetupCommands()
	if len(setup) == 0 {
		return nil
	}
	return []cli.CommandRequirementLike{
		common.NewInternalCommandGroup(".internal",
			common.NewInternalCommandGroup("setup", setup...),
		).Requirement(),
	}
}
