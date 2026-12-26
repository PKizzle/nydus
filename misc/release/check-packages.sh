#!/usr/bin/env bash
# Fails when a release package lacks a file it must ship. The package type and the platform are
# read from the file name, so pass the assets under their release names.
set -euo pipefail

[ $# -gt 0 ] || { echo "usage: check-packages.sh <package>..." >&2; exit 2; }

rc=0
for pkg in "$@"; do
  want=(nydusd nydusctl nydus-image nydusify)
  [[ $pkg == *-darwin-* ]] || want+=(containerd-nydus nydus-migrate nydus-credential-bridge
    nydus-optimizer-nri-plugin nydus-prefetchfiles-nri-plugin)
  conffiles=
  case "$pkg" in
    *.tgz) files=$(tar tzf "$pkg") ;;
    *.zip) files=$(unzip -Z1 "$pkg") ;;
    *.deb)
      files=$(dpkg-deb --fsys-tarfile "$pkg" | tar tf -)
      conffiles=$(dpkg-deb --info "$pkg" conffiles || true)
      ;;
    *.rpm)
      files=$(rpm -qlp "$pkg")
      conffiles=$(rpm -qcp "$pkg")
      ;;
    *) echo "$pkg: unknown package type" >&2; exit 2 ;;
  esac
  if [[ $pkg == *.deb || $pkg == *.rpm ]]; then
    want+=(usr/lib/systemd/system/nydus-snapshotter.service)
    if ! grep -qx /etc/nydus/config.toml <<< "$conffiles"; then
      echo "::error::$pkg: /etc/nydus/config.toml is missing or not marked as a config file"
      rc=1
    fi
  fi
  for f in "${want[@]}"; do
    grep -qE "(^|/)$f\$" <<< "$files" || { echo "::error::$pkg: $f is missing"; rc=1; }
  done
done
[ $rc -ne 0 ] || echo "$# package(s) complete"
exit $rc
