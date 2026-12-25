#!/usr/bin/env python3
"""Converts an OCI image to the v3 format and compares every file with what the layers say.

The files are read through the EROFS driver of the kernel. The devices it needs are unpacked from
the data blobs by the few lines of `device()`, so nothing of nydus reads what nydus wrote.

Needs root, loop devices, the erofs module, and the `zstd` command:

    sudo NYDUS_IMAGE=target/release/nydus-image NYDUSIFY=target/release/nydusify \
        misc/v3-images/test.py

Set NYDUS_V3 to the `nydus` binary of an upstream v3 release to have it check and serve the same
image as well (`nydus check`, `nydus fuse`, and `nydus fanotify` on Linux >= 6.14). That part is
skipped without it and does not run in CI. WORK_DIR has to be on ext4 or xfs for `fanotify`.
"""

import gzip
import hashlib
import io
import json
import os
import random
import signal
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time

NYDUS_IMAGE = os.environ.get("NYDUS_IMAGE", "target/release/nydus-image")
NYDUSIFY = os.environ.get("NYDUSIFY", "target/release/nydusify")
NYDUS_V3 = os.environ.get("NYDUS_V3")
BLOCK = 4096


def run(*args, ok=True):
    done = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if (done.returncode == 0) != ok:
        sys.exit(f"{'failed' if ok else 'did not fail'}: {' '.join(map(str, args))}\n"
                 f"{done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def sha(data):
    return hashlib.sha256(data).hexdigest()


# --- the source image ---------------------------------------------------------------------------

class Layer:
    """A layer tar, applied to `files` the way a container runtime stacks layers."""

    def __init__(self, files):
        self.files = files
        self.raw = io.BytesIO()
        self.tar = tarfile.open(fileobj=self.raw, mode="w", format=tarfile.PAX_FORMAT)

    def add(self, name, kind=tarfile.REGTYPE, data=b"", mode=0o644, uid=0, gid=0, mtime=1000,
            link="", dev=(0, 0), xattrs=None):
        info = tarfile.TarInfo(name)
        info.type, info.size, info.mode, info.uid, info.gid = kind, len(data), mode, uid, gid
        info.linkname, (info.devmajor, info.devminor) = link, dev
        info.mtime = int(mtime)
        info.pax_headers = {f"SCHILY.xattr.{k}": v for k, v in (xattrs or {}).items()}
        if mtime != int(mtime):
            info.pax_headers["mtime"] = repr(mtime)
        self.tar.addfile(info, io.BytesIO(data))
        if kind == tarfile.LNKTYPE:
            self.files[name] = self.files[link]
            return
        fmt = {tarfile.REGTYPE: stat.S_IFREG, tarfile.DIRTYPE: stat.S_IFDIR,
               tarfile.SYMTYPE: stat.S_IFLNK, tarfile.CHRTYPE: stat.S_IFCHR,
               tarfile.BLKTYPE: stat.S_IFBLK, tarfile.FIFOTYPE: stat.S_IFIFO}[kind]
        content = {tarfile.REGTYPE: sha(data), tarfile.SYMTYPE: link}.get(kind)
        self.files[name] = {
            "mode": oct(fmt | mode), "owner": (uid, gid), 
            "mtime": int(mtime) * 10**9 + round(mtime % 1 * 10**9),
            "rdev": os.makedev(*dev) if kind in (tarfile.CHRTYPE, tarfile.BLKTYPE) else 0,
            "xattrs": dict(xattrs or {}), "content": content}

    def remove(self, name, opaque=False):
        base, _, last = name.rpartition("/")
        marker = f"{name}/.wh..wh..opq" if opaque else f"{base}/.wh.{last}".lstrip("/")
        self.tar.addfile(tarfile.TarInfo(marker))
        for path in [p for p in self.files if p.startswith(name + "/") or p == name and not opaque]:
            del self.files[path]

    def finish(self):
        self.tar.close()
        return self.raw.getvalue()


def source_layers():
    noise = random.Random(1).randbytes
    files = {}
    low = Layer(files)
    for name in ("bin", "etc", "opaque", "opaque/old", "gone"):
        low.add(name, tarfile.DIRTYPE, mode=0o755)
    low.add("sticky", tarfile.DIRTYPE, mode=0o1777, uid=1000, gid=70000, xattrs={"user.dir": "1"})
    low.add("bin/large", data=noise(5 << 20) + b"tail", mode=0o4755, xattrs={"user.a": "b" * 300})
    low.add("bin/hard", tarfile.LNKTYPE, link="bin/large")
    low.add("bin/zeros", data=bytes(9 << 20))
    low.add("bin/hole", data=noise(3000) + bytes(6 << 20) + noise(10))
    low.add("bin/block", data=noise(BLOCK))
    low.add("etc/empty")
    low.add("etc/replaced", data=b"old")
    low.add("etc/time", data=b"t", mtime=1700000000.25)
    low.add("etc/link", tarfile.SYMTYPE, link="../bin/large", mode=0o777)
    low.add("etc/" + "n" * 250, data=b"long name")
    low.add("etc/null", tarfile.CHRTYPE, dev=(1, 3), mode=0o666)
    low.add("etc/disk", tarfile.BLKTYPE, dev=(259, 300000), mode=0o600)
    low.add("etc/pipe", tarfile.FIFOTYPE)
    low.add("etc/removed", data=b"x")
    low.add("opaque/old/file", data=b"x")
    low.add("gone/file", data=b"x")
    for i in range(1500):
        low.add(f"etc/many-{i:04}", data=noise(i % 97))
    first = low.finish()

    mid = Layer(files)
    mid.add("etc/replaced", data=b"new content", mode=0o600)
    mid.remove("etc/removed")
    mid.remove("gone")
    mid.remove("opaque", opaque=True)
    mid.add("opaque", tarfile.DIRTYPE, mode=0o700, mtime=2000)
    mid.add("opaque/new", data=noise(2 << 20))
    mid.add("sticky", tarfile.DIRTYPE, mode=0o755)
    second = mid.finish()

    top = Layer(files)
    top.add("only-a-directory", tarfile.DIRTYPE, mode=0o755)
    return files, [first, second, top.finish()]


def write_archive(path, tars):
    """An OCI layout with one layer of each compression."""
    zstd = subprocess.run(["zstd", "-c"], input=tars[1], stdout=subprocess.PIPE, check=True).stdout
    kind = "application/vnd.oci.image.layer.v1.tar"
    blobs = {}

    def blob(data, media):
        blobs[sha(data)] = data
        return {"mediaType": media, "digest": "sha256:" + sha(data), "size": len(data)}

    layers = [blob(gzip.compress(tars[0], mtime=0), kind + "+gzip"), blob(zstd, kind + "+zstd"),
              blob(tars[2], kind)]
    config = {"architecture": os.uname().machine.replace("x86_64", "amd64")
              .replace("aarch64", "arm64"), "os": "linux", "config": {"Env": ["A=b"]},
              "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha(t) for t in tars]},
              "history": [{"created_by": f"layer {i}"} for i in range(3)]}
    media = "application/vnd.oci.image.manifest.v1+json"
    manifest = {"schemaVersion": 2, "mediaType": media, "layers": layers,
                "config": blob(json.dumps(config).encode(),
                               "application/vnd.oci.image.config.v1+json"),
                "annotations": {"org.example.kept": "yes"}}
    index = {"schemaVersion": 2, "manifests": [blob(json.dumps(manifest).encode(), media)]}
    with tarfile.open(path, "w") as tar:
        entries = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
                   "index.json": json.dumps(index).encode(),
                   **{f"blobs/sha256/{name}": data for name, data in blobs.items()}}
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return config


# --- the converted image ------------------------------------------------------------------------

def read_archive(path):
    with tarfile.open(path) as tar:
        files = {m.name.removeprefix("./"): tar.extractfile(m).read() for m in tar if m.isfile()}
    blob = {f"sha256:{n.rpartition('/')[2]}": d for n, d in files.items() if n.startswith("blobs/")}
    for digest, data in blob.items():
        assert digest == "sha256:" + sha(data)
    entry = json.loads(files["index.json"])["manifests"][0]
    return json.loads(blob[entry["digest"]]), blob


def check_manifest(manifest, blobs, source_config, prefetch):
    *data, boot = manifest["layers"]
    assert manifest["mediaType"] == "application/vnd.oci.image.manifest.v1+json"
    assert manifest["annotations"] == {"org.example.kept": "yes"}
    for i, layer in enumerate(data):
        want = {"containerd.io/snapshot/nydus-blob": "true",
                "containerd.io/uncompressed": layer["digest"]}
        if prefetch and i == len(data) - 1:
            want["containerd.io/snapshot/nydus-blob-optimized"] = "true"
        assert layer["mediaType"] == "application/vnd.oci.image.layer.nydus.blob.v1"
        assert layer["annotations"] == want, layer
    tar = gzip.decompress(blobs[boot["digest"]])
    assert boot["mediaType"] == "application/vnd.oci.image.layer.v1.tar+gzip"
    assert boot["annotations"] == {"containerd.io/snapshot/nydus-bootstrap": "true",
                                   "containerd.io/snapshot/nydus-fs-version": "7",
                                   "containerd.io/uncompressed": "sha256:" + sha(tar)}
    config = json.loads(blobs[manifest["config"]["digest"]])
    diff_ids = [layer["annotations"]["containerd.io/uncompressed"] for layer in manifest["layers"]]
    assert config["rootfs"]["diff_ids"] == diff_ids
    assert {k: config[k] for k in ("architecture", "os", "config")} == \
        {k: source_config[k] for k in ("architecture", "os", "config")}

    with tarfile.open(fileobj=io.BytesIO(tar)) as entries:
        members = [(m.name, oct(m.mode), entries.extractfile(m).read() if m.isfile() else None)
                   for m in entries]
    ids = [layer["digest"].removeprefix("sha256:") for layer in data]
    metas = [(f"image/{i}.blob.meta", "0o444", meta_of(blobs["sha256:" + i])) for i in ids]
    assert members == [("image", "0o755", None), ("image/image.boot", "0o444", members[1][2]),
                       *metas]
    return members[1][2], ids


def meta_of(blob):
    footer = blob[-BLOCK:]
    assert footer[:8] == b"NDFOOTER"
    offset, size = struct.unpack_from("<QQ", footer, 64)
    return blob[offset:offset + size]


def device(blob):
    """The address space of a blob: its chunk groups unpacked, each chunk at a block of its own."""
    meta = meta_of(blob)
    assert meta[:8] == b"NDBLMETA"
    tables, at = {}, 24
    for _ in range(struct.unpack_from("<H", meta, 20)[0]):
        kind, header, _, _, size, count = struct.unpack_from("<HHHHII", meta, at)
        first = at + header
        tables[kind] = [meta[first + i * size:first + (i + 1) * size] for i in range(count)]
        at = first + (size * count + 7) // 8 * 8
    groups = [struct.unpack_from("<QIIII", entry) for entry in tables[1]]
    lengths = [struct.unpack("<I", entry)[0] for entry in tables[2]]
    out = bytearray(groups[-1][1] * BLOCK)
    for (start, block, chunk, size, _), (end, _, last, _, _) in zip(groups, groups[1:]):
        data = blob[start:end]
        if len(data) != size:
            data = subprocess.run(["zstd", "-dc"], input=data, stdout=subprocess.PIPE,
                                  check=True).stdout
        assert len(data) == size == sum(lengths[chunk:last])
        at, taken = block * BLOCK, 0
        for length in lengths[chunk:last]:
            out[at:at + length] = data[taken:taken + length]
            taken += length
            at += (length + BLOCK - 1) // BLOCK * BLOCK
    return bytes(out)


def read_tree(root):
    files, names = {}, {}
    for base, dirs, regular in os.walk(root):
        for name in dirs + regular:
            path = os.path.join(base, name)
            rel, st = os.path.relpath(path, root), os.lstat(path)
            content = None
            if stat.S_ISREG(st.st_mode):
                with open(path, "rb") as f:
                    content = hashlib.file_digest(f, "sha256").hexdigest()
                names.setdefault(st.st_ino, []).append(rel)
            elif stat.S_ISLNK(st.st_mode):
                content = os.readlink(path)
            files[rel] = {
                "mode": oct(st.st_mode), "owner": (st.st_uid, st.st_gid), "mtime": st.st_mtime_ns,
                "rdev": st.st_rdev, "content": content,
                "xattrs": {k: os.getxattr(path, k, follow_symlinks=False).decode()
                           for k in os.listxattr(path, follow_symlinks=False)}}
    links = [sorted(n) for n in names.values() if len(n) > 1]
    assert links == [["bin/hard", "bin/large"]], links
    return files


def compare(what, found, expected, whole_seconds=False):
    """`whole_seconds` leaves out the fraction of times, which RAFS images do not keep."""
    if whole_seconds:
        expected, found = ({path: {**f, "mtime": f["mtime"] // 10**9} for path, f in tree.items()}
                           for tree in (expected, found))
    wrong = [p for p in sorted(expected.keys() | found.keys()) if expected.get(p) != found.get(p)]
    for path in wrong[:10]:
        print(f"{path}:\n  expected {expected.get(path)}\n  found    {found.get(path)}")
    if wrong:
        sys.exit(f"{what}: {len(wrong)} of {len(expected)} files differ")
    print(f"ok: {what}: {len(found)} files equal")


def mount_in_kernel(work, boot, devices, expected, whole_seconds=False):
    loops, mnt = [], os.path.join(work, "mnt")
    os.makedirs(mnt, exist_ok=True)
    try:
        for i, data in enumerate([boot, *devices]):
            path = os.path.join(work, f"device{i}")
            with open(path, "wb") as f:
                # A loop device of size zero reports an error for each read.
                f.write(data or bytes(BLOCK))
            loops.append(run("losetup", "--show", "-r", "-f", path).strip())
        options = ",".join(["ro", *(f"device={loop}" for loop in loops[1:])])
        run("mount", "-t", "erofs", "-o", options, loops[0], mnt)
        try:
            compare("kernel", read_tree(mnt), expected, whole_seconds)
        finally:
            run("umount", mnt)
    finally:
        for loop in loops:
            run("losetup", "-d", loop)


def upstream(work, boot, blob_dir, expected):
    print(run(NYDUS_V3, "check", "--bootstrap", boot, "--blob-dir", blob_dir).count("VERIFIED"),
          "blobs checked by upstream")
    commands = ["fuse"]
    if tuple(int(n) for n in os.uname().release.split(".")[:2]) >= (6, 14):
        commands.append("fanotify")
    for command in commands:
        mnt, cache = os.path.join(work, command), os.path.join(work, f"cache-{command}")
        config = os.path.join(work, f"{command}.yaml")
        os.mkdir(mnt)
        os.mkdir(cache)
        with open(config, "w", encoding="utf-8") as f:
            f.write(f"backend:\n  type: local\n  config:\n    dir: {blob_dir}\n"
                    f"storage:\n  dir: {cache}\n")
        with open(os.path.join(work, f"{command}.log"), "w", encoding="utf-8") as log:
            server = subprocess.Popen([NYDUS_V3, command, "--bootstrap", boot, "--config", config,
                                       "--mountpoint", mnt], stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 30
            while not os.path.ismount(mnt):
                if server.poll() is not None or time.monotonic() > deadline:
                    with open(log.name, encoding="utf-8") as f:
                        sys.exit(f"upstream's {command} did not mount the image\n{f.read()}")
                time.sleep(0.1)
            compare(f"upstream {command}", read_tree(mnt), expected)
        finally:
            if os.path.ismount(mnt):
                run("umount", mnt)
            server.send_signal(signal.SIGTERM)
            server.wait()


def main():
    expected, tars = source_layers()
    with tempfile.TemporaryDirectory(prefix="v3-images-", dir=os.environ.get("WORK_DIR")) as work:
        source, pattern = os.path.join(work, "source.tar"), os.path.join(work, "prefetch.json")
        config = write_archive(source, tars)
        with open(pattern, "w", encoding="utf-8") as f:
            json.dump({"version": "v1", "files": [{"path": "/opaque/new"}, {
                "path": "/bin/large", "ranges": [[0, 1]]}]}, f)

        for name, options in (("none", ["--compressor", "none"]), ("zstd", []),
                              ("prefetch", ["--prefetch-pattern-file", pattern])):
            print(f"--- {name}")
            out = os.path.join(work, name)
            os.mkdir(out)
            archives = [os.path.join(out, "1.tar"), os.path.join(out, "2.tar")]
            for archive in archives:
                run(NYDUSIFY, "convert", "--fs-version", "7", "--nydus-image", NYDUS_IMAGE,
                    "--source", "registry.invalid/source:v1", "--source-archive", source,
                    "--target", "registry.invalid/target:v1", "--target-archive", archive,
                    "--work-dir", out, *options)
            manifest, blobs = read_archive(archives[0])
            assert manifest == read_archive(archives[1])[0], "two conversions differ"
            boot, ids = check_manifest(manifest, blobs, config, name == "prefetch")

            blob_dir, boot_path = os.path.join(out, "blobs"), os.path.join(out, "boot")
            os.mkdir(blob_dir)
            for blob in ids:
                with open(os.path.join(blob_dir, blob), "wb") as f:
                    f.write(blobs["sha256:" + blob])
            with open(boot_path, "wb") as f:
                f.write(boot)
            run(NYDUS_IMAGE, "check", "-D", blob_dir, boot_path)
            mount_in_kernel(out, boot, [device(blobs["sha256:" + i]) for i in ids], expected)
            if NYDUS_V3:
                upstream(out, boot_path, blob_dir, expected)

            with open(os.path.join(blob_dir, ids[0]), "r+b") as f:
                byte = f.read(1)
                f.seek(0)
                f.write(bytes([byte[0] ^ 1]))
            run(NYDUS_IMAGE, "check", "-D", blob_dir, boot_path, ok=False)
    print("all passed" if NYDUS_V3 else "all passed, without upstream's tools: NYDUS_V3 is not set")


if __name__ == "__main__":
    main()
