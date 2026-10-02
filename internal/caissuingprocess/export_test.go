package caissuingprocess

// SetBootstrapCrashHook stops an intermediate's bootstrap after a step, as a
// crash would, until the returned function restores the normal path.
func SetBootstrapCrashHook(hook func(caId string, step string) error) func() {
	bootstrapCrashHook = hook
	return func() { bootstrapCrashHook = nil }
}

// BootstrapSteps lists the bootstrap steps a crash can follow, in order.
var BootstrapSteps = []string{
	bootstrapStepKeyWritten,
	bootstrapStepPendingRecorded,
	bootstrapStepIssuanceRecorded,
	bootstrapStepCertificatePublished,
	bootstrapStepCertificateCommitted,
}

// LoadOneCa loads one CA without the configuration validation and the data
// directory lock Open adds, so a test can reach values a config may not hold.
var LoadOneCa = loadOneCa
