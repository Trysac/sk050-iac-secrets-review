#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
'go' 'mod' 'download'
'go' 'run' './scripts/check'
