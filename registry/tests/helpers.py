import json, os, shutil, stat, subprocess, sys, tempfile

REG = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
# The committed records are data: they live in the data repo (fuzz-corpus). Point FZ_ROOT at its registry/
# directory to run the tests that validate them; without it they are skipped.
DATA = os.environ.get("FZ_ROOT") or REG
HAVE_DATA = os.path.isdir(os.path.join(DATA, "findings"))
NEED_DATA = "set FZ_ROOT to the data repo's registry/ directory to validate the committed records"
FZ = os.path.join(REG, "fz.py")


def rmtree(path):
    def fix(fn, p, exc):
        try:
            os.chmod(p, stat.S_IRWXU)
            os.chmod(os.path.dirname(p), stat.S_IRWXU)
        except OSError:
            pass
        try:
            fn(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=fix)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


class TempRepo:
    """A throwaway repo layout: <root>/registry (FZ_ROOT), <root>/crashers, <root>/harnesses."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="fz-test-")
        self.reg = os.path.join(self.root, "registry")
        os.makedirs(os.path.join(self.reg, "findings"))

    def cleanup(self):
        rmtree(self.root)

    def env(self, **extra):
        e = dict(os.environ, FZ_ROOT=self.reg, FZ_REPO=self.root, GOTOOLCHAIN="local", FZ_NO_OPEN_PRS="1")
        e.pop("NTFY_TOPIC", None)
        e.update(extra)
        return e

    def fz(self, *args, **envx):
        p = subprocess.run([sys.executable, FZ] + list(args), env=self.env(**envx),
                           capture_output=True, text=True, timeout=900)
        return p.returncode, p.stdout + p.stderr

    def records(self):
        out = {}
        d = os.path.join(self.reg, "findings")
        for n in sorted(os.listdir(d)):
            with open(os.path.join(d, n)) as f:
                out[n[:-5]] = json.load(f)
        return out

    def index(self, name):
        p = os.path.join(self.reg, "index", name)
        if not os.path.exists(p):
            return {}
        with open(p) as f:
            return json.load(f)

    def add_record(self, rec):
        write(os.path.join(self.reg, "findings", rec["id"] + ".json"), json.dumps(rec, indent=2))
