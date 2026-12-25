#!/bin/sh
# Starts both images as the platform would: not root, read-only files, a volume for /data.
#   sh tools/smoke.sh        needs the images waysafe:core and waysafe:latest
set -eu
secret=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
for image in waysafe:core waysafe:latest; do
  name="waysafe-smoke-$$"
  trap 'docker rm -f "$name" >/dev/null 2>&1; docker volume rm "$name" >/dev/null 2>&1' EXIT
  run="--read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges -v $name:/data -e COOKIE_SECRET=$secret"
  # Production refuses to start on an empty volume without permission.
  if docker run --rm $run "$image" >/dev/null 2>&1; then echo "$image: started without a state"; exit 1; fi
  docker run -d --name "$name" $run -e WAYSAFE_CREATE_STATE=true "$image" >/dev/null
  tries=0
  until docker exec "$name" waysafe health 2>/dev/null; do
    tries=$((tries + 1)); [ $tries -lt 50 ] || { docker logs "$name"; exit 1; }; sleep 0.1
  done
  [ "$(docker exec "$name" id -u)" = 1001 ]
  docker exec "$name" sh -c 'mkdir /tmp/a && printf "import os\nfrom flask import request\nos.system(request.args[\"x\"])\n" > /tmp/a/a.py && cp /tmp/a/a.py /tmp/a/b.js && printf "const x = 1\n" > /tmp/a/b.js && waysafe scan /tmp/a -o /tmp/out' | grep '^Run status'
  docker stop "$name" >/dev/null
  [ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ]
  # The second start needs no permission: the state is there.
  docker rm "$name" >/dev/null
  docker run -d --name "$name" $run "$image" >/dev/null; sleep 0.5; docker exec "$name" waysafe health
  docker rm -f "$name" >/dev/null; docker volume rm "$name" >/dev/null; trap - EXIT
  echo "$image: ok, $(docker image inspect -f '{{.Size}}' "$image" | awk '{printf "%.0f MB", $1/1e6}')"
done
