#!/bin/sh
# OPT-IN containerd integration (containerd.install.enable): registers the nydus snapshotter with the
# node's containerd and selects it per runtime handler or as the CRI default.
#
# containerd 2.x merges drop-in files key by key, so the settings go into a drop-in of their own:
#   containerd    <dir>/conf.d/nydus-snapshotter.toml, plus one `imports` entry in config.toml if
#                 its imports do not cover that file
#   k3s and RKE2  <dir>/config-v3.toml.d/nydus-snapshotter.toml, which their base template imports
# containerd 1.x replaces a plugin's whole section with the drop-in's, and older k3s and RKE2
# templates import nothing: there a marked block is appended to config.toml or to the template.
#
# The new config is built in a copy of the config directory and must pass the node's own
# `containerd config dump` with the nydus settings in effect before any real file is replaced. A
# config that fails is left alone and the settings are printed instead, with exit 0: a failing init
# container would keep the snapshotter itself from starting.
set -eu

BEGIN='# BEGIN nydus-snapshotter (managed by helm)'
END='# END nydus-snapshotter (managed by helm)'
BASE_TEMPLATE='{{ template "base" . }}'
: "${RUNTIME:=auto}"
: "${SNAPSHOTTER_MODE:=runtime-handler}"
: "${AUTO_RESTART:=false}"
: "${RESTART_UNIT:=}"
: "${RUNTIME_HANDLER:=nydus}"
: "${SNAPSHOTTER_ADDRESS:?SNAPSHOTTER_ADDRESS is required}"
: "${K3S_TEMPLATE:=}"
: "${RKE2_TEMPLATE:=}"
: "${CONTAINERD_CONFIG:=}"
# HOST_SYSTEMD_ACTION=uninstall comes from the pre-delete hook.
ACTION=${HOST_SYSTEMD_ACTION:-install}
HOST_ETC=/host/etc           # -> /etc
OSREL="$HOST_ETC/os-release"

log() { echo ">> nydus containerd config: $*"; }
nsenter_host() { nsenter -t 1 -m -u -i -n -p -- "$@"; }
# Host path -> where this pod mounts it, and back.
pod_path() {
  case "$1" in
    /etc/*) echo "/host$1" ;;
    /var/lib/rancher/*) echo "/host/${1#/var/lib/rancher/}" ;;
    *) echo "$1" ;;
  esac
}
host_path() {
  case "$1" in
    /host/etc/*) echo "${1#/host}" ;;
    *) echo "/var/lib/rancher/${1#/host/}" ;;
  esac
}

detect_distro() {
  [ "$RUNTIME" != auto ] && { echo "$RUNTIME"; return; }
  [ -d /host/k3s/agent/etc/containerd ]  && { echo k3s; return; }
  [ -d /host/rke2/agent/etc/containerd ] && { echo rke2; return; }
  if [ -f "$OSREL" ]; then
    grep -qi 'bottlerocket' "$OSREL" && { echo bottlerocket; return; }
    grep -qiE 'gke|cos_|container-optimized' "$OSREL" && { echo managed; return; }
  fi
  { [ -d "$HOST_ETC/eks" ] || grep -qi 'amazon linux' "$OSREL" 2> /dev/null; } && { echo eks; return; }
  { [ -d "$HOST_ETC/containerd" ] || nsenter_host test -S /run/containerd/containerd.sock 2> /dev/null; } \
    && { echo containerd; return; }
  echo unknown
}

# settings [reduced]: the TOML. "reduced" leaves out the CRI table a config may already define.
settings() {
  cat << TOML
[proxy_plugins.nydus]
  type = "snapshot"
  address = "$SNAPSHOTTER_ADDRESS"
  [proxy_plugins.nydus.exports]
    enable_remote_snapshot_annotations = "true"
TOML
  cri="plugins.\"io.containerd.grpc.v1.cri\".containerd"
  images="plugins.'io.containerd.cri.v1.images'"
  runtime="plugins.'io.containerd.cri.v1.runtime'.containerd"
  # containerd 2.x migrates the old CRI table of a version 2 config before (2.3) or after (2.1)
  # merging drop-ins; only writing both tables takes effect either way.
  case "$MAJOR $VERSION" in
    1\ *) image_tables=$cri runtime=$cri ;;
    *\ 2) image_tables="$cri $images" runtime=$cri ;;
    *) image_tables=$images ;;
  esac
  if [ "${1:-}" != reduced ]; then
    # Nydus layers are recognised by the annotations, which CRI's own (non-transfer) pull drops
    # unless this is false.
    for t in $image_tables; do
      echo "[$t]"
      echo "  disable_snapshot_annotations = false"
      if [ "$SNAPSHOTTER_MODE" = global-default ]; then echo "  snapshotter = \"nydus\""; fi
    done
  fi
  if [ "$SNAPSHOTTER_MODE" != global-default ]; then
    if [ "$MAJOR" != 1 ]; then
      # The snapshotter of a pull for this handler; containerd 2.0 and 2.1 do not take it from the
      # runtime's own table.
      echo "[$images.runtime_platforms.$RUNTIME_HANDLER]"
      echo "  snapshotter = \"nydus\""
    fi
    cat << TOML
[$runtime.runtimes.$RUNTIME_HANDLER]
  runtime_type = "io.containerd.runc.v2"
  snapshotter = "nydus"
[$runtime.runtimes.$RUNTIME_HANDLER.options]
  SystemdCgroup = $SYSTEMD_CGROUP
TOML
  fi
  # The transfer service (CRI pulls since containerd 2.1) unpacks only into the snapshotters listed
  # here. One entry replaces the built-in overlayfs default, so that is written out too.
  if [ "$MAJOR" != 1 ]; then
    for s in $UNPACK; do
      echo "[[plugins.'io.containerd.transfer.v1.local'.unpack_config]]"
      echo "  platform = \"linux\""
      echo "  snapshotter = \"$s\""
      echo "  differ = \"walking\""
    done
  fi
}
block() { # appended to $NEW
  echo "$BEGIN"
  [ -s "$NEW" ] || echo "version = $VERSION"
  settings "$@"
  echo "$END"
}

# Prints a file without this script's block and `imports` entry.
strip() {
  [ -f "$1" ] || return 0
  awk -v b="$BEGIN" -v e="$END" -v s="$IMPORT, " '
    $0 == b { skip = 1 }
    !skip { i = index($0, s); if (i) $0 = substr($0, 1, i - 1) substr($0, i + length(s)); print }
    $0 == e { skip = 0 }' "$1"
}
# Adds the `imports` entry to config $1: to an existing top-level array, or on top.
add_import() {
  if awk '/^[ \t]*\[/ { exit } /^[ \t]*imports[ \t]*=[ \t]*\[/ { f = 1; exit } END { exit !f }' "$1"; then
    awk -v s="[$IMPORT, " '!done && /^[ \t]*imports[ \t]*=/ { sub(/\[/, s); done = 1 } 1' "$1"
  else
    echo "$BEGIN"
    [ -s "$1" ] || echo "version = $VERSION"
    echo "imports = [$IMPORT]"
    echo "$END"
    cat "$1"
  fi
}

# check <main config>: containerd loads it from the staged directory; the result is in $STAGE/dump.
check() {
  sed "s#$(host_path "$DIR")/#$(host_path "$STAGE")/#g" "$1" > "$STAGE/config.toml"
  nsenter_host "$CONTAINERD" --config "$(host_path "$STAGE")/config.toml" config dump \
    > "$STAGE/dump" 2> "$STAGE/err"
}
# get <table regex> <key>: an effective setting from the last check.
get() {
  awk -v t="$1" -v k="$2" '/^ *\[/ { on = ($0 ~ t) } on && $1 == k { gsub(/["\047]/, "", $3); print $3; exit }' \
    "$STAGE/dump"
}
# effective <main config>: it loads, and nydus is registered and selected.
effective() {
  check "$1" || return 1
  [ "$(get 'proxy_plugins[.].?nydus.?[]]$' address)" = "$SNAPSHOTTER_ADDRESS" ] || return 1
  if [ "$SNAPSHOTTER_MODE" = global-default ]; then
    [ "$(get "$IMAGES_TABLE" snapshotter)" = nydus ]
  else
    [ "$(get "containerd[.]runtimes[.].?$RUNTIME_HANDLER.?[]]\$" snapshotter)" = nydus ]
  fi
}

refuse() {
  log "NOT configured: $*"
  if [ -s "${STAGE:-/nonexistent}/err" ]; then
    grep -v 'level=\(info\|warning\)' "$STAGE/err" | tail -n 5 || true
  fi
  if [ "$CHANGED" = false ]; then log "no containerd file was changed."; fi
  if [ "$ACTION" != uninstall ]; then
    log "merge these settings into the node's containerd config by hand and restart the runtime:"
    settings
  fi
  exit 0
}

# refuse, but not with nydus settings of an earlier install left behind that stop containerd.
refuse_nydus() {
  cp "$STAGE/err" "$STAGE/err.refused"
  if [ -f "$DROPIN" ]; then cp "$DROPIN" "$STAGED_DROPIN"; fi
  if [ -f "$MAIN" ] && ! check "$MAIN"; then
    if [ -n "$TEMPLATE" ]; then settle_template; else replace "$NEW" "$MAIN"; fi
    replace /dev/null "$DROPIN"
    rm -f "${PENDING:?}"
    log "removed the settings of an earlier install: containerd does not start with them."
  fi
  mv "$STAGE/err.refused" "$STAGE/err"
  refuse "containerd rejects the config with nydus added, or another setting overrides it"
}

# replace <new content> <target>: rename over the target if the content differs. An empty result
# removes it. The first replaced version is kept as <target>.nydus-orig.
replace() {
  if [ ! -s "$1" ]; then
    if [ -e "$2" ]; then mark_changed; rm -f "${2:?}"; log "removed $(host_path "$2")"; fi
    return 0
  fi
  if [ -f "$2" ] && cmp -s "$1" "$2"; then return 0; fi
  mark_changed
  if [ -f "$2" ]; then
    cp -p "$2" "$2.nydus-new"
    if [ "$2" != "$DROPIN" ] && [ ! -e "$2.nydus-orig" ]; then
      cp -p "$2" "$2.nydus-orig.tmp"
      mv "$2.nydus-orig.tmp" "$2.nydus-orig"
    fi
  fi
  cat "$1" > "$2.nydus-new"
  sync "$2.nydus-new"
  mv -f "$2.nydus-new" "$2"
  log "wrote $(host_path "$2")"
}
# Set before the first write, so a run that dies before its restart is caught up by the next one.
mark_changed() {
  CHANGED=true
  mkdir -p "$(dirname "$DROPIN")"
  if [ "$AUTO_RESTART" = true ]; then : > "$PENDING"; fi
}

restart() { # candidate units
  if [ "$CHANGED" = false ] && [ ! -e "$PENDING" ]; then log "already up to date"; return 0; fi
  unit=$RESTART_UNIT
  for u in "$@"; do
    [ -n "$unit" ] || ! nsenter_host systemctl is-active --quiet "$u" 2> /dev/null || unit=$u
  done
  : "${unit:=$1}"
  # SAFETY: in global-default mode, restarting before the snapshotter is reachable routes ALL
  # pulls to an unavailable snapshotter (node-level failure). Never auto-restart here.
  if [ "$SNAPSHOTTER_MODE" = global-default ] && [ "$ACTION" != uninstall ]; then
    rm -f "${PENDING:?}"
    log "global-default: NOT restarting $unit (bootstrap-ordering hazard)."
    log "containerd uses nydus for EVERY pull after the restart, so the snapshotter must be Ready"
    log "first, or all pod and image operations fail. Then run on the host: systemctl restart $unit"
  elif [ "$AUTO_RESTART" != true ]; then
    log "autoRestart=false: apply on the host with: systemctl restart $unit"
  else
    log "restarting $unit"
    nsenter_host systemctl restart "$unit"
    rm -f "${PENDING:?}"
  fi
}

DISTRO="$(detect_distro)"
# Defaults for the printed settings when no containerd is inspected.
MAJOR=2 VERSION=3 SYSTEMD_CGROUP=true UNPACK="overlayfs nydus" CHANGED=false TEMPLATE=
case "$DISTRO" in
  k3s | rke2)
    DIR=/host/$DISTRO/agent/etc/containerd
    MAIN=$DIR/config.toml   # generated from the template on every start
    # The distribution's own binary; on PATH only in the k3s container image.
    for CONTAINERD in "/var/lib/rancher/$DISTRO/data/current/bin/containerd" \
      "/var/lib/rancher/$DISTRO/bin/containerd" containerd; do
      ! nsenter_host "$CONTAINERD" --version > /dev/null 2>&1 || break
    done
    if [ "$DISTRO" = k3s ]; then TEMPLATE=$K3S_TEMPLATE UNITS="k3s k3s-agent"
    else TEMPLATE=$RKE2_TEMPLATE UNITS="rke2-server rke2-agent"; fi ;;
  containerd | eks)
    MAIN=$(pod_path "${CONTAINERD_CONFIG:-/etc/containerd/config.toml}")
    DIR=$(dirname "$MAIN")
    CONTAINERD=containerd UNITS=containerd ;;
  bottlerocket)
    log "Bottlerocket's containerd config is settings-API only and does NOT support arbitrary"
    log "proxy_plugins (only overlayfs/soci). nydus requires a custom OS variant. Skipping."; exit 0 ;;
  *) refuse "distro '$DISTRO' is managed, locked or unrecognized" ;;
esac

case "$DIR" in /host/*/*) ;; *) refuse "$MAIN is not in a directory below /etc or /var/lib/rancher" ;; esac
[ ! -L "$MAIN" ] || refuse "$(host_path "$MAIN") is a symlink"
VER=$(nsenter_host "$CONTAINERD" --version 2> /dev/null | awk '{ sub(/^v/, "", $3); print $3 }') || true
[ -n "$VER" ] || refuse "cannot run the node's '$CONTAINERD' to check a config (is daemonset.hostPID off?)"
MAJOR=${VER%%.*}
if [ "$MAJOR" = 1 ]; then IMAGES_TABLE='grpc[.]v1[.]cri.[.]containerd[]]$'; else IMAGES_TABLE='cri[.]v1[.]images.[]]$'; fi
# A drop-in may not declare a higher schema version than the main config.
VERSION=$(awk '/^[ \t]*\[/ { exit } /^[ \t]*version[ \t]*=/ { gsub(/[^0-9]/, ""); print; exit }' "$MAIN" 2> /dev/null) || true
: "${VERSION:=2}"
log "distro=$DISTRO containerd=$VER config version=$VERSION mode=$SNAPSHOTTER_MODE action=$ACTION"

case "$DISTRO" in
  k3s | rke2)
    if [ "$VERSION" = 2 ]; then NAME=config; else NAME=config-v3; fi
    TEMPLATE=$(pod_path "${TEMPLATE:-$DIR/$NAME.toml.tmpl}")
    SUB=$NAME.toml.d ;;
  *) SUB=conf.d ;;
esac
DROPIN=$DIR/$SUB/nydus-snapshotter.toml
PENDING=$DROPIN.restart-pending
# A glob: containerd ignores one without matches, but does not start if a named file is missing.
IMPORT="\"$(host_path "$DIR")/$SUB/nydus-snapshotter*.toml\""

mkdir -p "$DIR"
# One run at a time: an uninstall can start while an install still runs.
exec 9< "$DIR"
flock 9
STAGE=$(dirname "$DIR")/.nydus-containerd-check
rm -rf "${STAGE:?}"
trap 'rm -rf "${STAGE:?}"' EXIT
mkdir -m 700 "$STAGE"
cp -a "$DIR/." "$STAGE/"
chmod 700 "$STAGE"
mkdir -p "$STAGE/$SUB"
STAGED_DROPIN=$STAGE/$SUB/nydus-snapshotter.toml
rm -f "${STAGED_DROPIN:?}"
NEW=$STAGE/nydus.main
strip "$MAIN" > "$NEW"
[ -z "$TEMPLATE" ] || strip "$TEMPLATE" > "$STAGE/nydus.tmpl"

# The config without nydus must load, both to extend it and to go back to it.
check "$NEW" || refuse "containerd rejects the existing config"

# Takes this script's block out of the template, and removes a template that holds nothing else.
settle_template() {
  [ -f "$TEMPLATE" ] || return 0
  if ! cmp -s "$STAGE/nydus.tmpl" "$TEMPLATE" && [ "$(grep -v '^[[:space:]]*$' "$STAGE/nydus.tmpl")" = "$BASE_TEMPLATE" ]; then
    : > "$STAGE/nydus.tmpl"
  fi
  replace "$STAGE/nydus.tmpl" "$TEMPLATE"
}

if [ "$ACTION" = uninstall ]; then
  TARGET=${TEMPLATE:-$MAIN}
  if [ -n "$TEMPLATE" ]; then
    settle_template
  elif [ -f "$MAIN" ]; then
    replace "$NEW" "$MAIN"
  fi
  replace /dev/null "$DROPIN"
  rm -f "${TARGET:?}.nydus-orig"
  if [ "$(get "$IMAGES_TABLE" snapshotter)" = nydus ]; then
    log "WARNING: a setting outside this chart still selects nydus as the default snapshotter."
    log "Remove it (k3s and RKE2: 'snapshotter: nydus' in /etc/rancher/$DISTRO/config.yaml) BEFORE"
    log "you restart the runtime; until then containerd cannot start any pod. Not restarting it."
    AUTO_RESTART=false
  fi
  # shellcheck disable=SC2086 # a list of unit names
  restart $UNITS
  rm -f "${PENDING:?}"
  exit 0
fi

if grep -qE "^ *disabled_plugins = .*[\"'](cri|io\.containerd\.(grpc\.v1\.cri|cri\.v1\.[a-z]+))[\"']" "$STAGE/dump"; then
  refuse "the CRI plugin is disabled (disabled_plugins)"
fi
# Match the cgroup driver of the node's own runc handler.
SYSTEMD_CGROUP=$(get 'runtimes[.].?runc.?[.]options[]]$' SystemdCgroup)
: "${SYSTEMD_CGROUP:=true}"
if grep -q "unpack_config" "$STAGE/dump"; then UNPACK=nydus; fi

use_dropin() {
  { echo "$BEGIN"; echo "version = $VERSION"; settings; echo "$END"; } > "$STAGE/nydus.dropin"
  cp "$STAGE/nydus.dropin" "$STAGED_DROPIN"
  if effective "$NEW"; then return 0; fi
  [ -z "$TEMPLATE" ] || return 1
  add_import "$NEW" > "$STAGE/nydus.imported"
  mv "$STAGE/nydus.imported" "$NEW"
  effective "$NEW"
}
# Leaves the settings variant that works in $variant.
use_block() {
  for variant in "" reduced; do
    { cat "$NEW"; block "$variant"; } > "$STAGE/nydus.appended"
    if effective "$STAGE/nydus.appended"; then
      [ "$(get "$IMAGES_TABLE" disable_snapshot_annotations)" = false ] || {
        log "WARNING: plain images work, nydus-format images do not: this config already defines the"
        log "CRI image settings. Set disable_snapshot_annotations = false there, or use containerd"
        log "2.x (k3s and RKE2: a release whose generated config imports config-v3.toml.d)."
      }
      return 0
    fi
  done
  return 1
}

if [ "$MAJOR" != 1 ] && use_dropin; then
  replace "$STAGE/nydus.dropin" "$DROPIN"
  if [ -n "$TEMPLATE" ]; then settle_template; else replace "$NEW" "$MAIN"; fi
elif [ "$MAJOR" = 1 ] || [ -n "$TEMPLATE" ]; then
  rm -f "${STAGED_DROPIN:?}"
  # Only the distribution's own `snapshotter` option selects the default here; check the config it
  # generates with that option set.
  if [ -n "$TEMPLATE" ] && [ "$SNAPSHOTTER_MODE" = global-default ]; then
    sed 's/^\( *snapshotter = \)"overlayfs"/\1"nydus"/' "$NEW" > "$STAGE/nydus.selected"
    mv "$STAGE/nydus.selected" "$NEW"
    log "also set 'snapshotter: nydus' in /etc/rancher/$DISTRO/config.yaml before the restart"
  fi
  use_block || refuse_nydus
  if [ -n "$TEMPLATE" ]; then
    [ -s "$STAGE/nydus.tmpl" ] || echo "$BASE_TEMPLATE" > "$STAGE/nydus.tmpl"
    { cat "$STAGE/nydus.tmpl"; block "$variant"; } > "$STAGE/nydus.new"
    replace "$STAGE/nydus.new" "$TEMPLATE"
  else
    replace "$STAGE/nydus.appended" "$MAIN"
  fi
else
  refuse_nydus
fi

if [ "$DISTRO" = eks ]; then
  log "NOTE: this in-place edit is LOST when the node is replaced. For durable config put the same"
  log "settings under spec.containerd.config of a nodeadm NodeConfig in the launch template user-data."
fi
# shellcheck disable=SC2086 # a list of unit names
restart $UNITS
