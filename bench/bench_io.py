"""Walk and delete benchmark: is this OS's thread default (yuma.platforms.io_threads) right here?

    python bench/bench_io.py                 # measure, print a table and one JSON line
    python bench/bench_io.py --check         # exit 1 if the default is > --factor x the fastest option
    sudo .venv/bin/python bench/bench_io.py --cold   # drop the file cache before every run

Everything happens in a fresh temporary folder that is deleted at the end; YUMA_TEST_SANDBOX is set
to it, so yuma refuses to touch anything else. --cold needs root: Linux writes 3 to
/proc/sys/vm/drop_caches, macOS runs `purge`; elsewhere it is ignored with a note.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def drop_caches() -> bool:
    try:
        if sys.platform.startswith("linux"):
            os.sync()
            with open("/proc/sys/vm/drop_caches", "w") as fh:
                fh.write("3\n")
            return True
        if sys.platform == "darwin":
            return subprocess.run(["purge"], capture_output=True).returncode == 0
    except OSError:
        return False
    return False


OLD = time.time() - 3 * 86400


def make_tree(root: str, dirs: int, files: int) -> None:
    for d in range(dirs):
        p = os.path.join(root, f"d{d}", "sub")
        os.makedirs(p)
        for f in range(files):
            fp = os.path.join(p, f"f{f}")
            with open(fp, "wb") as fh:
                fh.write(b"x" * 64)
            os.utime(fp, (OLD, OLD))  # well past the age cutoff (Windows file times can run ahead of time.time())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dirs", type=int, default=100)
    ap.add_argument("--files", type=int, default=500, help="files per folder")
    ap.add_argument("--threads", default="1,2,8", help="thread counts to compare")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--cold", action="store_true", help="drop the file cache before each run (root)")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--factor", type=float, default=2.0)
    a = ap.parse_args()

    work = tempfile.mkdtemp(prefix="yuma-bench-")
    os.environ["YUMA_TEST_SANDBOX"] = work
    from yuma.cleaner import Matcher, _walk, _WalkStats, clean_target
    from yuma.platforms import NAME, io_threads
    from yuma.targets import Target

    counts = sorted({int(t) for t in a.threads.split(",")})
    default = io_threads(8)
    counts = sorted(set(counts) | {default})
    cold = a.cold and drop_caches()
    note = "" if cold or not a.cold else " (--cold ignored: needs root on Linux or macOS)"
    results: dict[str, dict[int, float]] = {"walk": {}, "delete": {}}
    try:
        tree = os.path.join(work, "tree")
        make_tree(tree, a.dirs, a.files)
        n = a.dirs * a.files
        for t in counts:
            os.environ["YUMA_IO_THREADS"] = str(t)
            best = float("inf")
            for _ in range(a.repeat):
                if cold:
                    drop_caches()
                s = time.perf_counter()
                got = sum(1 for _ in _walk(tree, Matcher([]), _WalkStats(), None, 8))
                best = min(best, time.perf_counter() - s)
                assert got == n, (got, n)
            results["walk"][t] = best
        for t in counts:
            os.environ["YUMA_IO_THREADS"] = str(t)
            best = float("inf")
            for i in range(a.repeat):
                d = os.path.join(work, f"del-{t}-{i}")
                make_tree(d, max(1, a.dirs // 4), a.files)
                if cold:
                    drop_caches()
                s = time.perf_counter()
                r = clean_target(Target("bench", [d], "", literal=True, default_excludes=False), 1,
                                 dry_run=False, workers=8, walk_threads=8)
                best = min(best, time.perf_counter() - s)
                assert r.deleted == max(1, a.dirs // 4) * a.files, r
            results["delete"][t] = best
    finally:
        os.environ.pop("YUMA_IO_THREADS", None)
        shutil.rmtree(work, ignore_errors=True)

    print(f"{NAME}, {n} files, default threads = {default}, cache {'cold' if cold else 'warm'}{note}")
    print(f"{'threads':>8} {'walk ms':>9} {'delete ms':>10}")
    for t in counts:
        mark = " <- default" if t == default else ""
        print(f"{t:>8} {results['walk'][t] * 1000:>9.0f} {results['delete'][t] * 1000:>10.0f}{mark}")
    failed = []
    for kind, times in results.items():
        fastest = min(times.values())
        if times[default] > a.factor * fastest:
            failed.append(f"{kind}: default ({default} threads) {times[default] * 1000:.0f} ms vs fastest "
                          f"{fastest * 1000:.0f} ms ({min(times, key=times.get)} threads)")
    print(json.dumps({"os": NAME, "files": n, "cold": cold, "default": default,
                      "walk_ms": {t: round(v * 1000) for t, v in results["walk"].items()},
                      "delete_ms": {t: round(v * 1000) for t, v in results["delete"].items()}}))
    if failed:
        print("default thread count is off here:\n  " + "\n  ".join(failed))
        return 1 if a.check else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
