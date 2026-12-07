#!/bin/sh
set -eu
echo "demo-workload: app=${OORT_APP_ID:-demo-workload} version=${OORT_APP_VERSION:-0.1.0} digest=${OORT_CAPSULE_DIGEST:-none} simulated_runtime=${OORT_SIMULATED_RUNTIME:-0}"
