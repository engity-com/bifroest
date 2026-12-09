package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/engity-com/bifroest/internal/build/copr"
)

type coprSubmitOptions struct {
	Tag          string `flag:"tag" required:"true"`
	Revision     string `flag:"revision" required:"true"`
	SourceSHA256 string `flag:"source-sha256" required:"true"`
	DryRun       bool   `flag:"dry-run" description:"Verify published metadata and print the payload without submitting."`
}

func (o coprSubmitOptions) run(ctx context.Context, client copr.Client, output io.Writer, summary string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	payload := copr.Payload{SchemaVersion: 1, Tag: o.Tag, Revision: o.Revision, SourceSHA256: o.SourceSHA256}
	if o.DryRun {
		if err := client.Verify(ctx, payload); err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(payload)
	}
	id, err := client.Submit(ctx, payload, os.Getenv("COPR_WEBHOOK_URL"))
	if err != nil {
		return err
	}
	message := fmt.Sprintf("COPR build for %s: %s\n", o.Tag, copr.BuildURL(id))
	if _, err := io.WriteString(output, message); err != nil {
		return err
	}
	if summary != "" {
		file, err := os.OpenFile(summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		if _, err := io.WriteString(file, message); err != nil {
			return err
		}
	}
	return nil
}
