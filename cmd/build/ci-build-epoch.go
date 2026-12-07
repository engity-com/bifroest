package main

import (
	"context"
	"fmt"
	"os"
	"strconv"

	"github.com/engity-com/bifroest/internal/sourcebundle"
	"github.com/engity-com/bifroest/pkg/common"
)

func (this *base) writeBuildEpoch(ctx context.Context) (rErr error) {
	filename := os.Getenv("GITHUB_ENV")
	if filename == "" {
		return fmt.Errorf("GITHUB_ENV is required to write the build epoch")
	}
	source, err := sourcebundle.Inspect(ctx, ".", sourcebundle.SourceOptions{})
	if err != nil {
		return fmt.Errorf("cannot determine source date epoch: %w", err)
	}
	epoch := strconv.FormatInt(source.SourceDateEpoch, 10)
	f, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer common.KeepCloseError(&rErr, f)
	_, err = fmt.Fprintf(f, "SOURCE_DATE_EPOCH=%s\n", epoch)
	return err
}
