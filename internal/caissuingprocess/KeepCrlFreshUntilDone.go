package caissuingprocess

import (
	"context"
	"time"
)

// crlRefreshIntervalDivisor is how many times a CRL is refreshed before it
// expires. With a refresh every crl_ttl/4, the CRL written at time T is
// replaced at T+N/4, T+N/2 and T+3N/4, and the one written at T+N arrives no
// later than its own nextUpdate (T+N), so the published CRL never expires: a
// refresh that fails gets three more chances before the verifiers start
// rejecting it.
const crlRefreshIntervalDivisor = 4

// KeepCrlFreshUntilDone checks the CRL of this CA every crl_ttl/4 until ctx is done and rewrites
// it once less than half of crl_ttl is left; the same tick drops the expired idempotency records.
// Only the server needs it: a CLI run writes the CRL when it loads the CA and exits, while a
// server would otherwise publish its startup CRL until the first revoke and stop publishing a
// valid one crl_ttl later. The first refresh waits one interval: the caller has just written one.
func (oneCa *OneCaType) KeepCrlFreshUntilDone(ctx context.Context) {
	// crl_ttl is validated to be at least MinCrlTtl, so the interval is positive.
	interval := oneCa.caConfig.CrlTtl / crlRefreshIntervalDivisor
	oneCa.logger.InfoContext(ctx, "refreshing the CRL periodically", "interval", interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := oneCa.UpdateCrl(); err != nil {
				oneCa.logger.ErrorContext(ctx, "failed refreshing the CRL", "err", err)
			}
			if err := oneCa.PruneIdempotencyRecords(time.Now()); err != nil {
				oneCa.logger.ErrorContext(ctx, "failed pruning expired idempotency records", "err", err)
			}
		}
	}
}
