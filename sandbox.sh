#!/bin/sh
set -eu
name="crm-sandbox-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
 timeout 5 docker run --rm -i --name "$name" --runtime=runsc --network none --read-only --cap-drop ALL --security-opt no-new-privileges --memory 128m --memory-swap 128m --cpus .5 --pids-limit 32 --log-driver none crm-sandbox < "$1"
