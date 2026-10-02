#!/usr/bin/env bash
# Fails when production code is reachable only from tests (or from nothing): such code ships in
# the binary without being used by it. Test helpers belong in _test.go files.
#
# The tool version is pinned so the output is reproducible; DEADCODE overrides the command.
set -euo pipefail

DEADCODE=${DEADCODE:-go run golang.org/x/tools/cmd/deadcode@v0.52.0}

report=$($DEADCODE ./...)
if [ -n "$report" ]; then
	echo "production code that the binary never reaches:"
	echo "$report"
	exit 1
fi
