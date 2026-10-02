package mainprocess

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/tomaluca95/simple-ca/internal/caissuingprocess"
	"github.com/tomaluca95/simple-ca/internal/types"
)

func RunWithConfigFileData(
	ctx context.Context,
	logger *slog.Logger,
	configFile types.ConfigFileType,
) error {
	cas, unlock, err := caissuingprocess.Open(ctx, logger, configFile)
	if err != nil {
		return err
	}
	defer func() {
		if err := unlock(); err != nil {
			logger.ErrorContext(ctx, "failed to release the data directory lock", "err", err)
		}
	}()

	allErrors := []error{}
	for _, caId := range configFile.CaIdsParentsFirst() {
		oneCa := cas[caId]
		input := map[string]any{"runtime": "cli", "authorization": ""}
		if err := oneCa.IssueAllCsrInQueue(ctx, input); err != nil {
			allErrors = append(allErrors,
				fmt.Errorf("error in %s: %w", caId, err),
			)
		}

		if err := oneCa.UpdateCrl(); err != nil {
			allErrors = append(allErrors,
				fmt.Errorf("error in %s: %w", caId, err),
			)
		}
	}
	if len(allErrors) > 0 {
		return errors.Join(allErrors...)
	}
	return nil
}
