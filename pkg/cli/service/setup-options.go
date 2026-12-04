package service

type setupOptions struct {
	PrepareEnvironment bool `flag:"prepare-environment" visible:"false" default:"false" description:"Internal installer environment preparation."`
}
