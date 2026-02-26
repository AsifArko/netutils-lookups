#!/bin/bash
# Run netutils without activating venv
cd "$(dirname "$0")"
.venv/bin/netutils "$@"
