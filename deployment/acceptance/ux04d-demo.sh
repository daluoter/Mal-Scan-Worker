#!/usr/bin/env bash
set -euo pipefail
exec bash "$(dirname "$0")/ux01-demo.sh" --ux04d "$@"
