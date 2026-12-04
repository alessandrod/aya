#!/usr/bin/env bash
set -euo pipefail

# Startup options may precede the Bazel command.
for arg in "$@"; do
  case "$arg" in
    query)
      # Downstream modules omit dev dependencies and resolve their own lockfile.
      exec bazel "$@" --ignore_dev_dependency --lockfile_mode=off '//aya + //ebpf/aya-ebpf'
      ;;
    test)
      exec bazel "$@" //...
      ;;
  esac
done

echo "expected a Bazel query or test command" >&2
exit 2
