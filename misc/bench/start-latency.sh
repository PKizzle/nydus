#!/usr/bin/env bash
# Container start latency on one node: pull split (m0), start modes of a pulled image (m1), and
# the first start on a node without the image (m2).
#
# Usage:
#   sudo misc/bench/start-latency.sh [options] m0|m1|m2 IMAGE_REF...
#   misc/bench/start-latency.sh --dry-run [options] m0|m1|m2 IMAGE_REF...   (no root, runs nothing)
#
# Measurements:
#   m0  Pull split in a throwaway containerd namespace (--bench-namespace, default "bench"), not
#       the snapshotter's own, so nothing is converted or traced. t_fetch is
#       `ctr content fetch` (download only; skipped when the snapshotter namespace already has
#       the image), t_unpack is `ctr images pull --local` (unpack only: content is shared). That
#       pull runs client side and resolves the reference against the registry again, so t_unpack
#       includes one manifest resolve.
#       The images, snapshots and content references it created in that namespace stay until
#       --cleanup is given, which removes them and the namespace.
#   m1  Five start modes of an image already pulled into the snapshotter namespace (--namespace,
#       default "k8s.io"), --runs times each (accel-cold once, see below), as `ctr run --rm`
#       containers with unique ids that kubelet does not manage:
#         overlay-cold    a second tag bench.local/<image> makes the chain ambiguous, so plain
#                         overlay is served; page cache dropped. Needs --allow-tag.
#         overlay-hot     the same without the drop. Needs --allow-tag.
#         accel-cold      the accelerated image with no retained stage and no live daemon; page
#                         cache dropped. Run once: the run itself leaves a retained stage. The
#                         operator makes sure the stage is not retained (a freshly converted
#                         image, or one evicted beforehand).
#         accel-retained  stage retained, no live daemon, page cache dropped.
#         accel-hot       a holder container keeps the daemon live; no drop.
#       The bench.local tag is the only image record m1 creates, and it is removed on exit.
#   m2  First start on a node without the image, through CRI: `crictl pull` (its time is the
#       t_fetch column), then a pod sandbox and a container running the probe (t_probe, from
#       runp to the container's exit). Refuses an image the node already has. The sandbox is
#       always removed; the image stays unless --remove-image is given, which removes it only
#       when it has no reference but the pulled one. kubelet does not know the sandbox; should
#       it remove it during the run, the run fails. The probe container gets --probe-timeout
#       seconds to exit.
#
# Probe (m1, m2): with --profile, the container reads every file of the access profile (the
# snapshotter's prefetch-profiles/<key>.json, needs jq) in its order; --probe-cmd runs a shell
# command instead; with neither the container runs `true`. The image needs /bin/sh for the
# profile replay and for --probe-cmd.
#
# Output: one CSV line per run on stdout (and appended to --out FILE):
#   node,page_size,image,mode,t_fetch,t_unpack,t_prepare,t_view,t_daemon,t_probe,bytes_read,fanotify_fills,cpu_s
# Times are seconds; NA where the mode does not measure it. t_prepare, t_view, bytes_read and
# fanotify_fills are deltas of the snapshotter's metrics over the run (sysctl socket,
# --api-socket): the Prepare elapsed sum, node view build seconds, fanotify fill bytes and filled
# events. They are node-wide, so keep other container starts off the node while measuring.
# cpu_s is the containerd-nydus process's CPU time over the run. t_daemon is not measured (NA).
# t_view needs nydus_snapshotter_node_view_seconds, and bytes_read and fanotify_fills need
# nydus_snapshotter_fanotify_fill_bytes_total and nydus_snapshotter_fanotify_event_seconds: on a
# snapshotter without them those columns are NA.
# m1 also prints the median, minimum and maximum t_probe per mode to stderr.
#
# Changes node state: m0 pulls into its own namespace, m1 creates containers and drops the page
# cache (node-wide, `echo 1 > /proc/sys/vm/drop_caches`) for cold modes, m2 pulls the image and
# runs a pod sandbox. Nothing outside these is removed, and only with the flags named above.
#
# Options:
#   --dry-run              print the commands instead of running them, write nothing to --out;
#                          no root needed
#   --ctr CMD              ctr command line (default "ctr"; on k3s "k3s ctr")
#   --crictl CMD           crictl command line (default "crictl"; on k3s "k3s crictl")
#   --snapshotter NAME     containerd snapshotter name (default "nydus")
#   --namespace NS         the snapshotter's containerd namespace (default "k8s.io")
#   --bench-namespace NS   m0's throwaway namespace: "bench" (default) or "bench-<suffix>"
#   --hosts-dir DIR        registry hosts dir for m0 (default: k3s's certs.d when it exists)
#   --api-socket PATH      snapshotter sysctl socket
#                          (default /run/containerd-nydus/containerd-nydus-api.sock)
#   --runs N               runs per m1 mode (default 5)
#   --modes LIST           m1 modes, comma-separated (default: all five, in the order above)
#   --profile FILE         access profile JSON the probe replays
#   --probe-cmd CMD        shell command the probe runs in the container
#   --probe-timeout SECS   m2: longest wait for the probe container to exit (default 600)
#   --out FILE             also append the CSV lines to FILE
#   --cleanup              m0: remove what it created in the bench namespace, and the namespace
#   --allow-tag            m1: allow adding (and removing) the bench.local/<image> tag
#   --remove-image         m2: remove the image after the run
#   -h, --help             show this header
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; }
die() {
	echo "start-latency: $*" >&2
	exit 1
}
note() { echo "start-latency: $*" >&2; }

DRY_RUN=0
CTR=(ctr)
CRICTL=(crictl)
SNAPSHOTTER=nydus
NAMESPACE=k8s.io
BENCH_NAMESPACE=bench
HOSTS_DIR=
API_SOCKET=/run/containerd-nydus/containerd-nydus-api.sock
RUNS=5
MODES=overlay-cold,overlay-hot,accel-cold,accel-retained,accel-hot
PROFILE=
PROBE_CMD=
PROBE_TIMEOUT=600
OUT=
CLEANUP=0
ALLOW_TAG=0
REMOVE_IMAGE=0
K3S_HOSTS_DIR=/var/lib/rancher/k3s/agent/etc/containerd/certs.d

need_arg() { [ "$#" -ge 2 ] && [ -n "$2" ] || die "$1 needs a value"; }

while [ "$#" -gt 0 ]; do
	case "$1" in
	--dry-run) DRY_RUN=1 ;;
	--ctr) need_arg "$@"; read -r -a CTR <<<"$2"; shift ;;
	--crictl) need_arg "$@"; read -r -a CRICTL <<<"$2"; shift ;;
	--snapshotter) need_arg "$@"; SNAPSHOTTER=$2; shift ;;
	--namespace) need_arg "$@"; NAMESPACE=$2; shift ;;
	--bench-namespace) need_arg "$@"; BENCH_NAMESPACE=$2; shift ;;
	--hosts-dir) need_arg "$@"; HOSTS_DIR=$2; shift ;;
	--api-socket) need_arg "$@"; API_SOCKET=$2; shift ;;
	--runs) need_arg "$@"; RUNS=$2; shift ;;
	--modes) need_arg "$@"; MODES=$2; shift ;;
	--profile) need_arg "$@"; PROFILE=$2; shift ;;
	--probe-cmd) need_arg "$@"; PROBE_CMD=$2; shift ;;
	--probe-timeout) need_arg "$@"; PROBE_TIMEOUT=$2; shift ;;
	--out) need_arg "$@"; OUT=$2; shift ;;
	--cleanup) CLEANUP=1 ;;
	--allow-tag) ALLOW_TAG=1 ;;
	--remove-image) REMOVE_IMAGE=1 ;;
	-h | --help) usage; exit 0 ;;
	--) shift; break ;;
	-*) die "unknown option $1 (see --help)" ;;
	*) break ;;
	esac
	shift
done

[ "$#" -ge 2 ] || die "usage: start-latency.sh [options] m0|m1|m2 IMAGE_REF... (see --help)"
MEASURE=$1
shift
IMAGES=("$@")
case "$MEASURE" in m0 | m1 | m2) ;; *) die "unknown measurement $MEASURE (m0, m1 or m2)" ;; esac
case "$RUNS" in '' | *[!0-9]* | 0) die "--runs must be a positive integer" ;; esac
case "$PROBE_TIMEOUT" in '' | *[!0-9]* | 0) die "--probe-timeout must be a positive integer" ;; esac
# --cleanup removes everything in this namespace, so it must be one only this script uses.
case "$BENCH_NAMESPACE" in
bench | bench-?*) ;;
*) die "--bench-namespace must be bench or bench-<suffix>, not $BENCH_NAMESPACE" ;;
esac
[ "$BENCH_NAMESPACE" != "$NAMESPACE" ] || die "--bench-namespace must differ from --namespace"
for mode in ${MODES//,/ }; do
	case "$mode" in
	overlay-cold | overlay-hot | accel-cold | accel-retained | accel-hot) ;;
	*) die "unknown m1 mode $mode" ;;
	esac
done
if [ "$MEASURE" = m1 ] && [ "$ALLOW_TAG" -eq 0 ] && [[ ",$MODES," == *,overlay-* ]]; then
	die "the overlay modes add a bench.local/<image> tag: pass --allow-tag, or --modes without them"
fi
if [ -n "$PROFILE" ] && [ -n "$PROBE_CMD" ]; then
	die "--profile and --probe-cmd are exclusive"
fi
if [ "$DRY_RUN" -eq 0 ]; then
	[ "$(id -u)" -eq 0 ] || die "must run as root (or pass --dry-run)"
	[ -z "$PROFILE" ] || command -v jq >/dev/null || die "--profile needs jq"
	[ -z "$PROFILE" ] || [ -r "$PROFILE" ] || die "cannot read $PROFILE"
fi
if [ -z "$HOSTS_DIR" ] && [ -d "$K3S_HOSTS_DIR" ]; then
	HOSTS_DIR=$K3S_HOSTS_DIR
fi

# Run a command, or print it under --dry-run.
run() {
	if [ "$DRY_RUN" -eq 1 ]; then
		printf '+' >&2
		printf ' %q' "$@" >&2
		printf '\n' >&2
		return 0
	fi
	"$@"
}

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", b - a }'; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/start-latency.XXXXXX")
CLEANUP_CMDS=()
on_exit() {
	local i
	for ((i = ${#CLEANUP_CMDS[@]} - 1; i >= 0; i--)); do
		eval "${CLEANUP_CMDS[i]}" || note "cleanup failed: ${CLEANUP_CMDS[i]}"
	done
	rm -rf "$WORK"
}
trap on_exit EXIT
trap 'exit 130' INT TERM
# Queue a command (an argv) for exit; they run latest first.
at_exit() { CLEANUP_CMDS+=("$(printf '%q ' "$@")"); }

NODE=$(hostname -s 2>/dev/null || hostname)
PAGE_SIZE=$(getconf PAGESIZE)
ctr_ns() { local ns=$1; shift; run "${CTR[@]}" -n "$ns" "$@"; }

# Snapshotter metrics, one scrape into a file. An unreachable socket leaves the file empty, and
# the metric deltas become NA.
scrape() {
	if [ "$DRY_RUN" -eq 1 ] || ! curl -sf --max-time 10 --unix-socket "$API_SOCKET" \
		http://localhost/metrics >"$1" 2>/dev/null; then
		: >"$1"
	fi
}
# Sum of the samples of metric $2 in scrape $1 whose labels contain $3.
metric_sum() {
	awk -v name="$2" -v label="${3-}" '
		{ split($1, a, "{") }
		a[1] == name && (label == "" || index($1, label) > 0) { sum += $2; seen = 1 }
		END { if (seen) printf "%.6f", sum; else printf "NA" }' "$1"
}
# Difference of metric $3 (labels containing $4) between scrapes $1 and $2, divided by $5.
delta() {
	local before after
	before=$(metric_sum "$1" "$3" "${4-}")
	after=$(metric_sum "$2" "$3" "${4-}")
	if [ "$before" = NA ] || [ "$after" = NA ]; then
		echo NA
	else
		awk -v a="$before" -v b="$after" -v s="${5:-1}" -v f="${6:-%.3f}" 'BEGIN { printf f, (b - a) / s }'
	fi
}
# CPU seconds of the containerd-nydus process so far, or NA.
snapshotter_cpu() {
	local pid stat
	pid=$(pgrep -xo containerd-nydus 2>/dev/null) || { echo NA; return; }
	stat=$(cat "/proc/$pid/stat" 2>/dev/null) || { echo NA; return; }
	# Fields after the parenthesised command name; utime and stime are fields 14 and 15.
	stat=${stat##*) }
	awk -v t="$(getconf CLK_TCK)" '{ printf "%.2f", ($12 + $13) / t }' <<<"$stat"
}

# Snapshot the counters before a run; finish_run prints the CSV line from the deltas.
begin_run() {
	scrape "$WORK/before.prom"
	CPU_BEFORE=$(snapshotter_cpu)
}
finish_run() { # image mode t_fetch t_unpack t_probe
	local after_cpu cpu line
	scrape "$WORK/after.prom"
	after_cpu=$(snapshotter_cpu)
	cpu=NA
	if [ "$CPU_BEFORE" != NA ] && [ "$after_cpu" != NA ]; then
		cpu=$(awk -v a="$CPU_BEFORE" -v b="$after_cpu" 'BEGIN { printf "%.2f", b - a }')
	fi
	local b=$WORK/before.prom a=$WORK/after.prom
	line=$(printf '%s,%s,%s,%s,%s,%s,%s,%s,NA,%s,%s,%s,%s' "$NODE" "$PAGE_SIZE" "$1" "$2" "$3" "$4" \
		"$(delta "$b" "$a" snapshotter_snapshot_operation_elapsed_milliseconds_sum 'snapshot_operation="prepare"' 1000)" \
		"$(delta "$b" "$a" nydus_snapshotter_node_view_seconds_sum)" \
		"$5" \
		"$(delta "$b" "$a" nydus_snapshotter_fanotify_fill_bytes_total '' 1 %.0f)" \
		"$(delta "$b" "$a" nydus_snapshotter_fanotify_event_seconds_count 'result="filled"' 1 %.0f)" \
		"$cpu")
	echo "$line"
	[ -z "$OUT" ] || [ "$DRY_RUN" -eq 1 ] || echo "$line" >>"$OUT"
}

drop_caches() {
	run sync
	if [ "$DRY_RUN" -eq 1 ]; then
		echo "+ echo 1 > /proc/sys/vm/drop_caches" >&2
	else
		echo 1 >/proc/sys/vm/drop_caches
	fi
}

# The probe: a container command line, with any mount it needs in PROBE_MOUNT.
PROBE_MOUNT=()
PROBE=(true)
if [ -n "$PROFILE" ]; then
	if [ "$DRY_RUN" -eq 0 ]; then
		jq -r '.files[].path' "$PROFILE" >"$WORK/paths"
	else
		: >"$WORK/paths"
	fi
	PROBE_MOUNT=(--mount "type=bind,src=$WORK/paths,dst=/.bench-paths,options=rbind:ro")
	# shellcheck disable=SC2016 # expanded by the container's shell
	PROBE=(/bin/sh -c 'while IFS= read -r p; do cat -- "$p" >/dev/null 2>&1; done </.bench-paths')
elif [ -n "$PROBE_CMD" ]; then
	PROBE=(/bin/sh -c "$PROBE_CMD")
fi

has_image() { # namespace ref
	[ "$DRY_RUN" -eq 0 ] || return 1
	grep -qxF -- "$2" <<<"$("${CTR[@]}" -n "$1" images ls -q "name==$2" 2>/dev/null)"
}
# Remove image record $2 from namespace $1 if it is there (the record only: m1's own tag).
remove_tag() {
	if [ "$DRY_RUN" -eq 1 ] || has_image "$1" "$2"; then
		ctr_ns "$1" images rm "$2" >/dev/null
	fi
}
# Remove container $2 of namespace $1 and its task, if it exists.
remove_container() {
	if [ "$DRY_RUN" -eq 1 ] || grep -qxF -- "$2" <<<"$("${CTR[@]}" -n "$1" containers ls -q)"; then
		ctr_ns "$1" tasks rm -f "$2" >/dev/null || true
		ctr_ns "$1" containers rm "$2" >/dev/null
	fi
}

measure_m0() {
	local img=$1 t0 t1 t_fetch=NA t_unpack hosts=()
	[ -z "$HOSTS_DIR" ] || hosts=(--hosts-dir "$HOSTS_DIR")
	begin_run
	if has_image "$NAMESPACE" "$img"; then
		note "$img is already in $NAMESPACE: unpack only"
	else
		t0=$(now)
		ctr_ns "$BENCH_NAMESPACE" content fetch "${hosts[@]}" "$img" >/dev/null
		t1=$(now)
		t_fetch=$(elapsed "$t0" "$t1")
	fi
	t0=$(now)
	ctr_ns "$BENCH_NAMESPACE" images pull --local --snapshotter "$SNAPSHOTTER" "${hosts[@]}" "$img" >/dev/null
	t1=$(now)
	t_unpack=$(elapsed "$t0" "$t1")
	finish_run "$img" m0 "$t_fetch" "$t_unpack" NA
}

m0_cleanup() {
	if [ "$CLEANUP" -eq 0 ]; then
		note "left in namespace $BENCH_NAMESPACE; remove with --cleanup, or:"
		note "  ${CTR[*]} -n $BENCH_NAMESPACE images rm --sync <ref>...; then remove its snapshots and content, and ${CTR[*]} namespaces rm $BENCH_NAMESPACE"
		return
	fi
	local ref key digest
	for ref in "${IMAGES[@]}"; do
		ctr_ns "$BENCH_NAMESPACE" images rm --sync "$ref" >/dev/null || true
	done
	if [ "$DRY_RUN" -eq 0 ]; then
		# Committed snapshots of the namespace, children first; each rm of a parent still in use
		# fails and is retried on the next pass.
		for _ in 1 2 3 4 5 6 7 8; do
			for key in $("${CTR[@]}" -n "$BENCH_NAMESPACE" snapshots --snapshotter "$SNAPSHOTTER" ls | awk 'NR > 1 { print $1 }'); do
				"${CTR[@]}" -n "$BENCH_NAMESPACE" snapshots --snapshotter "$SNAPSHOTTER" rm "$key" 2>/dev/null || true
			done
		done
		for digest in $("${CTR[@]}" -n "$BENCH_NAMESPACE" content ls -q); do
			"${CTR[@]}" -n "$BENCH_NAMESPACE" content rm "$digest" >/dev/null 2>&1 || true
		done
	fi
	run "${CTR[@]}" namespaces rm "$BENCH_NAMESPACE" ||
		note "namespace $BENCH_NAMESPACE is not empty yet; check ${CTR[*]} -n $BENCH_NAMESPACE snapshots ls"
}

# One `ctr run --rm` of the probe; prints its wall time.
probe_once() { # namespace ref id
	local t0 t1
	t0=$(now)
	ctr_ns "$1" run --rm --snapshotter "$SNAPSHOTTER" "${PROBE_MOUNT[@]}" "$2" "$3" "${PROBE[@]}" >/dev/null
	t1=$(now)
	elapsed "$t0" "$t1"
}

summarize() { # mode values...
	local mode=$1
	shift
	printf '%s\n' "$@" | sort -n | awk -v m="$mode" '
		{ v[NR] = $1 }
		END { if (NR) printf "%s: median %.3f s, min %.3f s, max %.3f s, n %d\n", m,
			(NR % 2 ? v[(NR + 1) / 2] : (v[NR / 2] + v[NR / 2 + 1]) / 2), v[1], v[NR], NR }' >&2
}

measure_m1() {
	local img=$1 mode ref runs i t id holder tag times tagged=0
	if [ "$DRY_RUN" -eq 0 ] && ! has_image "$NAMESPACE" "$img"; then
		die "$img is not in namespace $NAMESPACE; pull it first"
	fi
	tag="bench.local/${img#*/}"
	# Only a tag this run created is removed, so refuse to start over someone else's.
	if has_image "$NAMESPACE" "$tag"; then
		die "$tag already exists in $NAMESPACE; remove it (${CTR[*]} -n $NAMESPACE images rm $tag) if a previous run left it"
	fi
	for mode in ${MODES//,/ }; do
		ref=$img
		runs=$RUNS
		holder=
		case "$mode" in
		overlay-*)
			ref=$tag
			if [ "$tagged" -ne 1 ]; then
				ctr_ns "$NAMESPACE" images tag "$img" "$tag" >/dev/null
				at_exit remove_tag "$NAMESPACE" "$tag"
				tagged=1
			fi
			;;
		accel-*)
			# The overlay modes' tag would keep the chain ambiguous.
			if [ "$tagged" -eq 1 ]; then
				remove_tag "$NAMESPACE" "$tag"
				tagged=2
			fi
			;;
		esac
		[ "$mode" != accel-cold ] || runs=1
		if [ "$mode" = accel-hot ]; then
			holder="bench-$$-holder-$IMAGE_INDEX"
			at_exit remove_container "$NAMESPACE" "$holder"
			ctr_ns "$NAMESPACE" run -d --snapshotter "$SNAPSHOTTER" "$img" "$holder" /bin/sh -c 'sleep 3600' >/dev/null
		fi
		times=()
		for ((i = 1; i <= runs; i++)); do
			case "$mode" in *-cold | accel-retained) drop_caches ;; esac
			id="bench-$$-$IMAGE_INDEX-$mode-$i"
			begin_run
			t=$(probe_once "$NAMESPACE" "$ref" "$id")
			finish_run "$img" "$mode" NA NA "$t"
			times+=("$t")
		done
		summarize "$mode" "${times[@]}"
		[ -z "$holder" ] || remove_container "$NAMESPACE" "$holder"
	done
}

m1_leftovers() {
	[ "$DRY_RUN" -eq 0 ] || return 0
	local left
	left=$("${CTR[@]}" -n "$NAMESPACE" containers ls -q | grep "^bench-$$-" || true)
	[ -z "$left" ] || note "containers left in $NAMESPACE: $left"
}

# The image's id, then its references (repo tags and repo digests), one per line.
image_refs() {
	"${CRICTL[@]}" inspecti -o go-template \
		--template '{{.status.id}}{{"\n"}}{{range .status.repoTags}}{{.}}{{"\n"}}{{end}}{{range .status.repoDigests}}{{.}}{{"\n"}}{{end}}' "$1"
}

# `crictl rmi` removes every reference of the image id, so remove $1 only while its references
# are the one tag and the one digest of the pull: never another tag or repository of that id.
remove_pulled_image() {
	local img=$1 refs tags digests
	if [ "$DRY_RUN" -eq 1 ]; then
		run "${CRICTL[@]}" rmi "$img"
		return
	fi
	refs=$(image_refs "$img") || { note "cannot inspect $img; not removing it"; return; }
	tags=$(sed 1d <<<"$refs" | grep -v '@' || true)
	digests=$(sed 1d <<<"$refs" | grep '@' || true)
	if [ "$(grep -c . <<<"$tags")" -gt 1 ] || [ "$(grep -c . <<<"$digests")" -gt 1 ] ||
		{ [ -n "$tags" ] && [ -n "$digests" ] && [ "${digests%@*}" != "${tags%:*}" ]; }; then
		note "$img has other references, not removing it: $(sed 1d <<<"$refs" | tr '\n' ' ')"
		return
	fi
	"${CRICTL[@]}" rmi "$img" >/dev/null
}

measure_m2() {
	local img=$1 t0 t1 t_pull t_probe pod cid state ids='' id deadline
	if [ "$DRY_RUN" -eq 0 ] && "${CRICTL[@]}" inspecti "$img" >/dev/null 2>&1; then
		die "$img is already on this node; m2 needs a node without it"
	fi
	if [ "$DRY_RUN" -eq 0 ]; then
		ids=$("${CRICTL[@]}" images -q) || die "cannot list the node's images"
	fi
	cat >"$WORK/pod.json" <<-EOF
		{"metadata": {"name": "bench-$$", "namespace": "default", "uid": "bench-$$"},
		 "log_directory": "$WORK", "linux": {}}
	EOF
	local probe_json
	probe_json=$(printf '%s\n' "${PROBE[@]}" | awk '
		{ gsub(/\\/, "\\\\"); gsub(/"/, "\\\""); printf "%s\"%s\"", (NR > 1 ? ", " : ""), $0 }')
	local mounts=
	if [ -n "$PROFILE" ]; then
		mounts=", \"mounts\": [{\"host_path\": \"$WORK/paths\", \"container_path\": \"/.bench-paths\", \"readonly\": true}]"
	fi
	cat >"$WORK/ctr.json" <<-EOF
		{"metadata": {"name": "probe"}, "image": {"image": "$img"},
		 "command": [$probe_json], "log_path": "probe.log", "linux": {}$mounts}
	EOF
	begin_run
	t0=$(now)
	run "${CRICTL[@]}" pull "$img" >/dev/null
	t1=$(now)
	t_pull=$(elapsed "$t0" "$t1")
	if [ "$DRY_RUN" -eq 0 ]; then
		id=$(image_refs "$img" | head -n 1) || die "cannot inspect $img after the pull"
		# Another reference already held this image, so the pull fetched nothing. The new tag
		# stays: removing it would remove the other reference too.
		if grep -qxF -- "$id" <<<"$ids"; then
			die "$img is image $id, already on this node under another reference; m2 needs a node without it"
		fi
	fi
	if [ "$REMOVE_IMAGE" -eq 1 ]; then
		at_exit remove_pulled_image "$img"
	fi
	t0=$(now)
	pod=$(run "${CRICTL[@]}" runp "$WORK/pod.json") || die "runp failed"
	pod=${pod:-POD}
	at_exit run "${CRICTL[@]}" rmp -f "$pod"
	cid=$(run "${CRICTL[@]}" create "$pod" "$WORK/ctr.json" "$WORK/pod.json") || die "create failed"
	cid=${cid:-CONTAINER}
	run "${CRICTL[@]}" start "$cid" >/dev/null
	if [ "$DRY_RUN" -eq 0 ]; then
		deadline=$((SECONDS + PROBE_TIMEOUT))
		while :; do
			state=$("${CRICTL[@]}" inspect -o go-template --template '{{.status.state}}' "$cid")
			[ "$state" != CONTAINER_EXITED ] || break
			[ "$SECONDS" -lt "$deadline" ] || die "the probe did not exit within $PROBE_TIMEOUT s (state $state)"
			sleep 0.1
		done
	fi
	t1=$(now)
	t_probe=$(elapsed "$t0" "$t1")
	finish_run "$img" m2 "$t_pull" NA "$t_probe"
}

note "measurement $MEASURE on $NODE (page size $PAGE_SIZE)$([ "$DRY_RUN" -eq 0 ] || echo ', dry run')"
case "$MEASURE" in
m0) note "containerd namespace: $BENCH_NAMESPACE (snapshotter namespace $NAMESPACE is only read)" ;;
m1) note "containerd namespace: $NAMESPACE" ;;
m2) note "containerd namespace: the CRI plugin's (k8s.io unless configured otherwise)" ;;
esac
echo "node,page_size,image,mode,t_fetch,t_unpack,t_prepare,t_view,t_daemon,t_probe,bytes_read,fanotify_fills,cpu_s"
IMAGE_INDEX=0
for img in "${IMAGES[@]}"; do
	IMAGE_INDEX=$((IMAGE_INDEX + 1))
	"measure_$MEASURE" "$img"
done
case "$MEASURE" in
m0) m0_cleanup ;;
m1) m1_leftovers ;;
esac
