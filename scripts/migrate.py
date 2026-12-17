#!/usr/bin/env python3
"""Copy legacy data unchanged into a new, private location. Never modifies source."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import stat
import tempfile

def inside(parent, child):
    return child == parent or parent in child.parents

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()

def migrate(source, target, document_root):
    source = source.resolve(strict=True)
    doc = document_root.resolve(strict=True)
    if not target.is_absolute():
        raise ValueError("target must be absolute")
    target = target.parent.resolve(strict=True) / target.name
    if inside(doc, target) or inside(target, doc) or inside(source, target) or inside(target, source):
        raise ValueError("target must be separate and outside DocumentRoot")
    if target.exists() or target.is_symlink():
        raise ValueError("target already exists; use a new directory")
    for name in ("data", "edits", "private"):
        p = source / name
        if p.is_symlink() or not p.is_dir():
            raise ValueError("missing or linked legacy directory: " + name)
    tmp = Path(tempfile.mkdtemp(prefix=".oneline-migration-", dir=target.parent))
    count = 0
    try:
        for name in ("data", "edits", "private"):
            for root, dirs, files in os.walk(source / name, followlinks=False):
                src_dir = Path(root)
                dest_dir = tmp / src_dir.relative_to(source)
                dest_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.chmod(dest_dir, 0o700)
                for d in dirs:
                    if (src_dir / d).is_symlink():
                        raise ValueError("symbolic link in source directory")
                for f in files:
                    src = src_dir / f
                    if not stat.S_ISREG(src.lstat().st_mode):
                        raise ValueError("non-regular source file")
                    if f in (".htaccess", ".gitkeep"):
                        continue
                    original = sha(src)
                    dst = dest_dir / f
                    # Stage directory is private from creation, before any bytes are copied.
                    shutil.copyfile(src, dst)
                    os.chmod(dst, 0o600)
                    if original != sha(dst) or original != sha(src):
                        raise ValueError("source changed or copy verification failed")
                    count += 1
        for name in ("private/sessions", "mcp"):
            (tmp / name).mkdir(mode=0o700, parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            raise ValueError("target appeared during migration")
        # Destination is new and parent must be controlled by the operator.
        tmp.rename(target)
        print(f"Verified {count} files. Source untouched.")
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--target", type=Path, required=True)
    p.add_argument("--document-root", type=Path, required=True)
    a = p.parse_args()
    try:
        migrate(a.source, a.target, a.document_root)
    except (OSError, ValueError) as e:
        p.exit(1, f"Migration stopped: {e}\n")
