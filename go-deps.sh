#!/bin/sh
set -eu

# Minimum Go version written to every go.mod. Any 1.27.x release satisfies it.
export GO_MIN=1.27
export GOTOOLCHAIN=auto

# Update each module and refresh any existing vendored dependencies for Traefik.
# The second tidy raises the minimum again if a dependency needs a newer Go.
find . -name go.mod -not -path '*/vendor/*' -not -path '*/.git/*' -execdir sh -c 'go get -u all && go mod edit -go="$GO_MIN" -toolchain=none && go mod tidy && if [ -d vendor ]; then go mod vendor; fi' \;
