#!/usr/bin/env bash
# The registry fault cases of misc/fanotify/registry-faults-test.sh on the fusedev path. Needs
# root, FUSE and python3, but no particular kernel.
DRIVER=fusedev exec bash "$(dirname "$0")/../fanotify/registry-faults-test.sh"
