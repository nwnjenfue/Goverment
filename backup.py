#!/usr/bin/env python3
"""Резервное копирование и проверка восстановления.

  python3 backup.py create [data] [backups]   — создать копию (база + файлы + контрольные суммы)
  python3 backup.py verify <архив.zip>        — проверить копию восстановлением во временную папку
  python3 backup.py restore <архив.zip> <папка>
"""
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import zipfile
from datetime import datetime


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def create(data_dir="data", out_dir="backups"):
    os.makedirs(out_dir, exist_ok=True)
    name = os.path.join(out_dir, f"ncis-{datetime.now():%Y%m%d-%H%M%S}.zip")
    with tempfile.TemporaryDirectory() as tmp:
        snapshot = os.path.join(tmp, "ncis.db")
        src, dst = sqlite3.connect(os.path.join(data_dir, "ncis.db")), sqlite3.connect(snapshot)
        with dst:
            src.backup(dst)                     # согласованный снимок работающей базы
        src.close(); dst.close()
        items = {"ncis.db": snapshot}
        files = os.path.join(data_dir, "files")
        items.update({f"files/{n}": os.path.join(files, n) for n in sorted(os.listdir(files))})
        manifest = {arc: sha(path) for arc, path in items.items()}
        with zipfile.ZipFile(name, "w", zipfile.ZIP_DEFLATED) as z:
            for arc, path in items.items():
                z.write(path, arc)
            z.writestr("manifest.json", json.dumps(manifest, indent=1))
    return name


def restore(archive, target):
    if os.path.exists(target) and os.listdir(target):
        raise SystemExit(f"Папка {target} не пустая: восстановление отменено.")
    with zipfile.ZipFile(archive) as z:
        manifest = json.loads(z.read("manifest.json"))
        for arc, digest in manifest.items():
            if arc.startswith("/") or ".." in arc:
                raise SystemExit("Подозрительный путь в архиве.")
            z.extract(arc, target)
            if sha(os.path.join(target, arc)) != digest:
                raise SystemExit(f"Контрольная сумма не совпала: {arc}")
    con = sqlite3.connect(os.path.join(target, "ncis.db"))
    result = con.execute("PRAGMA integrity_check").fetchone()[0]
    con.close()
    if result != "ok":
        raise SystemExit("База повреждена: " + result)
    return len(manifest)


def verify(archive):
    with tempfile.TemporaryDirectory() as tmp:
        return restore(archive, os.path.join(tmp, "restored"))


if __name__ == "__main__":
    cmd, args = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if cmd == "create":
        print("Создана копия:", create(*args))
    elif cmd == "verify" and args:
        print(f"Копия проверена восстановлением: {verify(args[0])} объектов, контрольные суммы совпадают.")
    elif cmd == "restore" and len(args) == 2:
        print(f"Восстановлено объектов: {restore(*args)}")
    else:
        print(__doc__)
