package common

import (
	"context"

	cli "github.com/echocat/cli4g"
)

// InternalCommand deliberately exposes no visibility/profile setters. Every node
// in an internal command tree is hidden and available only to local invocations.
type InternalCommand struct {
	requirement cli.CommandRequirementLike
}

func NewInternalCommand[O any](name string, handler func(context.Context, O) error) InternalCommand {
	return InternalCommand{cli.NewCommand[O](name).
		WithVisible(false).
		WithProfiles(ProfileExecutable).
		WithHandler(handler)}
}

func NewInternalCommandGroup(name string, children ...InternalCommand) InternalCommand {
	group := cli.NewSimpleCommand(name).
		WithVisible(false).
		WithProfiles(ProfileExecutable)
	for _, child := range children {
		group.WithCommand(child.requirement)
	}
	return InternalCommand{group}
}

func (c InternalCommand) Requirement() cli.CommandRequirementLike {
	return c.requirement
}
