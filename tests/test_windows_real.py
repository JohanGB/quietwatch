"""Las ramas de Windows contra el Windows real (en CI). En otros sistemas se omiten."""
import os
import subprocess
import sys
import threading
import time

import psutil
import pytest

import metrics
from config import Config
from metrics import MB, Sampler, private_bytes
from scanner import creation_time, is_link_dir, scan

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="solo Windows")


def test_private_bytes_sees_memory_that_was_allocated():
    code = "import time; x = bytearray(64 * 1024 * 1024); print('listo', flush=True); time.sleep(60)"
    # Con un entorno virtual, python.exe es un lanzador: el proceso que reserva es su hijo.
    parent = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
    try:
        assert parent.stdout.readline().strip() == b"listo"
        family = [psutil.Process(parent.pid), *psutil.Process(parent.pid).children(recursive=True)]
        mem = max((p.memory_info() for p in family), key=private_bytes)
        assert mem.private > 64 * MB and private_bytes(mem) == mem.private
        seen = {p.pid: p for p in Sampler().sample(1.0).procs}
        assert max(seen[p.pid].private_mb for p in family) > 64
    finally:
        for p in psutil.Process(parent.pid).children(recursive=True):
            p.kill()
        parent.kill()
        parent.wait()


def test_pseudo_processes_are_left_out():
    names = {p.name.lower() for p in Sampler().sample(1.0).procs}
    assert names and not names & {n.lower() for n in metrics._IGNORED_NAMES}


def test_creation_time_is_the_real_one(tmp_path):
    before = time.time()
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    os.utime(f, (1, 1))
    assert before - 2 <= creation_time(str(f)) <= time.time() + 2


def test_junction_is_not_followed(tmp_path):
    root, outside = tmp_path / "raiz", tmp_path / "afuera"
    root.mkdir()
    outside.mkdir()
    (root / "propio.bin").write_bytes(b"x" * (2 * MB))
    (outside / "ajeno.bin").write_bytes(b"x" * (3 * MB))
    link = root / "union"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True)
    assert is_link_dir(os.stat(link, follow_symlinks=False))
    rows, cancelled = scan(str(root), Config(scan_min_mb=1), threading.Event())
    assert not cancelled and [os.path.basename(r[0]) for r in rows] == ["propio.bin"]
