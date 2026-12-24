#!/usr/bin/env bash
set -o pipefail
"$@" 2>&1 | tee /output/output.txt
