package caissuingprocess_test

import "time"

// soon is the notAfter of a test certificate: an hour from now.
func soon() time.Time { return time.Now().Add(time.Hour) }
