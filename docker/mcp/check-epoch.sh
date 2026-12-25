#!/bin/sh
# Checks the ONION_BUILD_EPOCH build argument. Run by docker/mcp/Dockerfile and
# by scripts/check-dockerfiles.sh, which feeds it known-false values.
#
# Exit 0 for an empty value (a dev build) or 9 to 11 digits and nothing else.
# The whole value is tested, so a value with a newline cannot pass because one
# of its lines looks right.
v=$1
if [ -z "$v" ]; then
  exit 0
fi
case $v in
  *[!0-9]*)
    echo "ONION_BUILD_EPOCH must be Unix seconds (9 to 11 digits and nothing else)" >&2
    exit 1
    ;;
esac
n=${#v}
if [ "$n" -lt 9 ] || [ "$n" -gt 11 ]; then
  echo "ONION_BUILD_EPOCH must be Unix seconds (9 to 11 digits and nothing else)" >&2
  exit 1
fi
