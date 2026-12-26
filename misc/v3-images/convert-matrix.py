#!/usr/bin/env python3
"""Converts an image between all formats and compares every file with the original OCI image.

    OCI, RAFS v5, RAFS v6, zran (--oci-ref), v3 and dual images to OCI, RAFS v6, zran and v3

An OCI result is applied layer by layer here, a v3 one is mounted by the kernel, and the others
are served by nydusd. See test.py for the image and the requirements; this needs /dev/fuse, too:

    sudo NYDUS_IMAGE=target/release/nydus-image NYDUSIFY=target/release/nydusify \
        NYDUSD=target/release/nydusd misc/v3-images/convert-matrix.py

RAFS v5 images are built by the `nydus-image` of Nydus v2.4.7, which NYDUS_IMAGE_V2 names. They are
left out without it. v2.4.3 does not take the FIFO of the test image.
"""

import gzip
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

from test import (NYDUS_IMAGE, NYDUSIFY, compare, device, mount_in_kernel, read_archive, read_tree,
                  run, sha, source_layers, write_archive)

NYDUSD = os.environ.get("NYDUSD", "target/release/nydusd")
NYDUS_IMAGE_V2 = os.environ.get("NYDUS_IMAGE_V2")
TARGETS = {"oci": ["--reverse"], "v6": ["--fs-version", "6"], "zran": ["--oci-ref"],
           "v3": ["--fs-version", "7"]}
RAFS = ("v6", "zran")
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


def convert(work, source, target, options, ok=True, builder=NYDUS_IMAGE):
    return run(NYDUSIFY, "convert", "--nydus-image", builder, "--work-dir", work,
               "--source", "registry.invalid/source:v1", "--source-archive", source,
               "--target", "registry.invalid/target:v1", "--target-archive", target, *options,
               ok=ok)


def unpacked(layer):
    if layer[:2] == b"\x1f\x8b":
        return gzip.decompress(layer)
    if layer[:4] == b"\x28\xb5\x2f\xfd":
        return subprocess.run(["zstd", "-dc"], input=layer, stdout=subprocess.PIPE,
                              check=True).stdout
    return layer


def names(tar):
    with tarfile.open(fileobj=io.BytesIO(tar)) as entries:
        return sorted(m.name for m in entries)


def apply(tars):
    """The files of an OCI image, stacked the way a container runtime does it."""
    kinds = {tarfile.REGTYPE: stat.S_IFREG, tarfile.DIRTYPE: stat.S_IFDIR,
             tarfile.SYMTYPE: stat.S_IFLNK, tarfile.CHRTYPE: stat.S_IFCHR,
             tarfile.BLKTYPE: stat.S_IFBLK, tarfile.FIFOTYPE: stat.S_IFIFO}
    files = {}
    for raw in tars:
        added = {}
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            for m in tar:
                base, _, last = m.name.rpartition("/")
                if last == ".wh..wh..opq":
                    files = {p: f for p, f in files.items() if not p.startswith(base + "/")}
                    continue
                if last.startswith(".wh."):
                    gone = os.path.join(base, last.removeprefix(".wh."))
                    files = {p: f for p, f in files.items()
                             if p != gone and not p.startswith(gone + "/")}
                    continue
                if m.islnk():
                    added[m.name] = added[m.linkname.lstrip("/")]
                    continue
                if not m.isdir():
                    files = {p: f for p, f in files.items() if not p.startswith(m.name + "/")}
                content = {tarfile.REGTYPE: lambda m=m: sha(tar.extractfile(m).read()),
                           tarfile.SYMTYPE: lambda m=m: m.linkname}.get(m.type, lambda: None)()
                whole, _, part = m.pax_headers.get("mtime", str(int(m.mtime))).partition(".")
                prefix = "SCHILY.xattr."
                added[m.name] = {
                    "mode": oct(kinds[m.type] | m.mode), "owner": (m.uid, m.gid),
                    "mtime": int(whole) * 10**9 + int(part.ljust(9, "0")[:9]),
                    "rdev": os.makedev(m.devmajor, m.devminor) if m.isdev() and not m.isfifo()
                    else 0,
                    "xattrs": {k.removeprefix(prefix): v for k, v in m.pax_headers.items()
                               if k.startswith(prefix)}, "content": content}
        files.update(added)
    assert files["bin/hard"] is files["bin/large"], "the hard link is a copy"
    return files


def serve(work, boot, blob_dir):
    """The files of a RAFS image as nydusd serves them."""
    mnt, config = os.path.join(work, "fuse"), os.path.join(work, "nydusd.json")
    boot_path, cache = os.path.join(work, "boot"), os.path.join(work, "cache")
    os.makedirs(mnt)
    os.makedirs(cache)
    with open(boot_path, "wb") as f:
        f.write(boot)
    with open(config, "w", encoding="utf-8") as f:
        json.dump({"device": {"backend": {"type": "localfs", "config": {"dir": blob_dir}},
                              "cache": {"type": "blobcache", "config": {"work_dir": cache}}},
                   "mode": "direct", "enable_xattr": True}, f)
    started = int(time.time()) * 10**9
    with open(os.path.join(work, "nydusd.log"), "w", encoding="utf-8") as log:
        server = subprocess.Popen([NYDUSD, "--config", config, "--mountpoint", mnt, "--bootstrap",
                                   boot_path], stdout=log, stderr=log)
    try:
        deadline = time.monotonic() + 30
        while not os.path.ismount(mnt):
            if server.poll() is not None or time.monotonic() > deadline:
                with open(log.name, encoding="utf-8") as f:
                    sys.exit(f"nydusd did not mount the image\n{f.read()}")
            time.sleep(0.1)
        # nydusd shows the time it started at for a file of time 0.
        return {path: {**f, "mtime": f["mtime"] if f["mtime"] < started else 0}
                for path, f in read_tree(mnt).items()}
    finally:
        if os.path.ismount(mnt):
            run("umount", mnt)
        server.terminate()
        server.wait()


def verify(work, archive, target, expected, whole_seconds):
    """Compares the files of the image and returns its manifest, config and blobs. Without files
    to compare with, returns those of a RAFS image."""
    manifest, blobs = read_archive(archive)
    config = json.loads(blobs[manifest["config"]["digest"]])
    assert config["config"] == {"Env": ["A=b"]}
    assert len(config["rootfs"]["diff_ids"]) == len(manifest["layers"])
    kept = [h for h in config["history"] if h["created_by"].startswith("layer ")]
    assert len(kept) == 3, config["history"]
    layers = [blobs[layer["digest"]] for layer in manifest["layers"]]
    if target == "oci":
        tars = [unpacked(layer) for layer in layers]
        assert config["rootfs"]["diff_ids"] == ["sha256:" + sha(tar) for tar in tars]
        assert sum(not h.get("empty_layer") for h in config["history"]) == len(layers)
        compare("layers", apply(tars), expected, whole_seconds)
        return manifest, config, blobs
    boot, data = None, []
    for desc, layer in zip(manifest["layers"], layers):
        if desc["annotations"].get("containerd.io/snapshot/nydus-bootstrap"):
            with tarfile.open(fileobj=io.BytesIO(gzip.decompress(layer))) as tar:
                boot = tar.extractfile("image/image.boot").read()
        else:
            data.append(layer)
    if target == "v3":
        mount_in_kernel(work, boot, [device(blob) for blob in data], expected, whole_seconds)
        return manifest, config, blobs
    blob_dir = os.path.join(work, "blobs")
    os.mkdir(blob_dir)
    for blob in data:
        with open(os.path.join(blob_dir, sha(blob)), "wb") as f:
            f.write(blob)
    found = serve(work, boot, blob_dir)
    if expected is None:
        return found
    compare("nydusd", found, expected, whole_seconds)
    return manifest, config, blobs


def write_dual(path, archives):
    """The images of `archives`, an OCI and a nydus one, under one index."""
    blobs, entries = {}, []
    platform = {"os": "linux", "architecture": {"x86_64": "amd64", "aarch64": "arm64"}[
        os.uname().machine]}
    for archive, nydus in zip(archives, (False, True)):
        with tarfile.open(archive) as tar:
            entry = json.loads(tar.extractfile("index.json").read())["manifests"][0]
        blobs.update(read_archive(archive)[1])
        marker = {"artifactType": "application/vnd.nydus.image.manifest.v1+json"} if nydus else {}
        entries.append({"mediaType": MANIFEST, "digest": entry["digest"], "size": entry["size"],
                        "platform": platform, **marker})
    with tarfile.open(path, "w") as tar:
        # The nydus image comes first: the markers count, not the order.
        for name, data in {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}', "index.json":
                           json.dumps({"schemaVersion": 2, "manifests": entries[::-1]}).encode(),
                           **{d.replace("sha256:", "blobs/sha256/"): b for d, b in blobs.items()}
                           }.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


def prefetch_list(work, archive):
    """The paths the image prefetches, as `nydus-image` reads them."""
    manifest, blobs = read_archive(archive)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        for desc in manifest["layers"]:
            path = os.path.join(tmp, desc["digest"].removeprefix("sha256:"))
            data = blobs[desc["digest"]]
            if desc["annotations"].get("containerd.io/snapshot/nydus-bootstrap"):
                path = boot = os.path.join(tmp, "boot")
                with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))) as tar:
                    data = tar.extractfile("image/image.boot").read()
            with open(path, "wb") as f:
                f.write(data)
        done = subprocess.run([NYDUS_IMAGE, "inspect", "-D", tmp, "-B", boot, "-R", "prefetch"],
                              capture_output=True, check=True)
    return {path for file in json.loads(done.stdout) for path in file["path"]}


def main():
    expected, tars = source_layers()
    results = {}
    with tempfile.TemporaryDirectory(prefix="matrix-", dir=os.environ.get("WORK_DIR")) as work:
        sources = {"oci": os.path.join(work, "oci.tar")}
        source_config = write_archive(sources["oci"], tars)
        originals = [layer["digest"] for layer in read_archive(sources["oci"])[0]["layers"]]
        for target, options in list(TARGETS.items())[1:]:
            sources[target] = os.path.join(work, f"{target}.tar")
            convert(work, sources["oci"], sources[target], options)
        if NYDUS_IMAGE_V2:
            sources["v5"] = os.path.join(work, "v5.tar")
            convert(work, sources["oci"], sources["v5"], ["--fs-version", "5"],
                    builder=NYDUS_IMAGE_V2)
            # Nydus v2 takes the mode of a hard link from the entry of the link and the metadata
            # of a directory an upper layer does not list from nowhere: its image has what is
            # to be kept.
            in_v5 = verify(tempfile.mkdtemp(dir=work), sources["v5"], "v5", None, True)
        sources["dual"] = os.path.join(work, "dual.tar")
        write_dual(sources["dual"], [sources["oci"], sources["v6"]])

        for source, source_archive in sources.items():
            has_originals = source in ("oci", "zran", "dual")
            wanted = in_v5 if source == "v5" else expected
            for target, options in TARGETS.items():
                print(f"--- {source} to {target}")
                out = tempfile.mkdtemp(dir=work)
                archive = os.path.join(out, "image.tar")
                if source == target == "oci" or target == "zran" and not has_originals:
                    log = convert(out, source_archive, archive, options, ok=False)
                    want = "no nydus bootstrap layer" if target == "oci" else "original OCI layers"
                    assert want in log, log
                    assert not os.path.exists(archive)
                    results[source, target] = "refused"
                    continue
                convert(out, source_archive, archive, options)
                whole_seconds = target in RAFS or source in ("v5", "v6")
                manifest, config, blobs = verify(out, archive, target, wanted, whole_seconds)
                results[source, target] = "equal"
                digests = [layer["digest"] for layer in manifest["layers"]]
                if target == "zran":
                    assert set(originals) <= set(digests), "the original layers are not reused"
                if target in ("oci", "v3"):
                    # RAFS images are published without the annotations of their source.
                    kept = None if source in ("v5", "v6", "zran") else {"org.example.kept": "yes"}
                    assert manifest.get("annotations") == kept, manifest
                if target != "oci":
                    continue
                if has_originals:
                    assert digests == originals
                    assert config["rootfs"] == source_config["rootfs"]
                    results[source, target] = "original layers"
                elif source == "v3":
                    layers = [unpacked(blobs[digest]) for digest in digests]
                    assert [names(tar) for tar in layers] == [names(tar) for tar in tars]
                    results[source, target] = "equal, layer by layer"
                else:
                    assert len(digests) == 1
                    results[source, target] = "equal, one layer"

        print("--- prefetch list of a v3 image")
        listed, archive = os.path.join(work, "listed.tar"), os.path.join(work, "again.tar")
        pattern = os.path.join(work, "prefetch.json")
        with open(pattern, "w", encoding="utf-8") as f:
            json.dump({"version": "v1", "files": [{"path": "/opaque/new"}, {
                "path": "/bin/large", "ranges": [[0, 1]]}]}, f)
        convert(work, sources["oci"], listed, [*TARGETS["v3"], "--prefetch-pattern-file", pattern])
        want = prefetch_list(work, listed)
        assert want == {"/opaque/new", "/bin/large", "/bin/hard"}, want
        convert(work, listed, archive, TARGETS["v3"])
        assert prefetch_list(work, archive) == want
        # RAFS has nothing that names its prefetch blob, which comes after those of the layers.
        convert(work, listed, archive, TARGETS["v6"])
        blobs = len(read_archive(archive)[0]["layers"]) - 1
        assert blobs == len(read_archive(sources["v6"])[0]["layers"]), blobs
        # An optimized image gives the layers of any other.
        tars = os.path.join(work, "listed-oci.tar"), os.path.join(work, "plain-oci.tar")
        for source, target in zip((listed, sources["v3"]), tars):
            convert(work, source, target, TARGETS["oci"])
        assert read_archive(tars[0])[0]["layers"] == read_archive(tars[1])[0]["layers"]
        print("ok")
    print()
    print(f"{'from / to':12}" + "".join(f"{target:24}" for target in TARGETS))
    for source in sources:
        print(f"{source:12}" + "".join(f"{results[source, t]:24}" for t in TARGETS))


if __name__ == "__main__":
    main()
