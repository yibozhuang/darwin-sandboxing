#!/bin/sh
# SPDX-License-Identifier: MIT

echo "Hello, ${1:-world}! Running sandboxed via keg."
echo "machine: $(uname -mrs)"
echo "date:    $(date)"
