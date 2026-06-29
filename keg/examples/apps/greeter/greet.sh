#!/bin/sh
echo "Hello, ${1:-world}! Running sandboxed via keg."
echo "machine: $(uname -mrs)"
echo "date:    $(date)"
