package main

import (
	"context"
	"net/http"
	"time"
)

func newDependencies(b *base) *dependencies {
	result := &dependencies{
		base:               b,
		resolveImageDigest: resolveDependencyImageDigest,
		conptyHTTPClient:   &http.Client{Timeout: time.Minute},
		toolHTTPClient:     &http.Client{Timeout: time.Minute},
		miseCommand:        runDependencyMise,
		goLicensesLatest:   resolveGoLicensesVersion,
	}

	result.caCerts = newDependenciesCaCerts(result)

	return result
}

type dependencies struct {
	base *base

	caCerts            *dependenciesCaCerts
	resolveImageDigest dependencyImageDigestResolver
	conptyHTTPClient   *http.Client
	toolHTTPClient     *http.Client
	miseCommand        dependencyMiseCommand
	goLicensesLatest   func(context.Context) (string, error)
}
