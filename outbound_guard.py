#!/usr/bin/env python3
"""outbound-guard: a git pre-push hook that refuses private material leaving a private workspace.

Secret scanners (gitleaks, TruffleHog) answer "is there a credential in this push?". This hook also asks
"does this push carry anything that only makes sense on MY machine?": a pointer to a local notes file that is
not in the pushed tree, an internal hostname or home-directory path, a commit made by an automation identity,
a tool's config file that should never land in someone else's repository. It runs on every push from the
machine (install it as the global pre-push hook) and fails closed.

WHICH COMMITS are judged: those on no remote at all, plus OUR commits (author = this repo's user.email, the
global user.email, an address listed in the config, or an author of the commits on no remote) that the
destination does not have yet. A teammate's published history is theirs and never blocks us; our own commit is
judged even if it already sits on another remote (a private fork) or the destination is a bare URL or a remote
never fetched.

WHAT is checked on those commits:
  0. secrets           gitleaks, always with the guard's own config: an in-repo .gitleaks.toml, .gitleaksignore
                       or `gitleaks:allow` comment is inert, so a repository cannot switch the scan off.
  1. tool files        a NEW file whose path matches `tool_files` (editing an existing one is fine; its added
                       lines still go through checks 2 and 3).
  2. markers           added lines or commit messages matching a configured regex (home paths, internal hosts,
                       project code names...).
  3. local pointers    a relative path in an added line that does NOT exist in the tree being pushed but DOES
                       exist on this machine near the repo (an ancestor folder inside a workspace root, or one
                       level under it) and belongs to a private repo there (one with no remote, not ignored).
                       That is a reference to local material, whatever the folder is called. One idea instead of
                       a list of folder names.
  4. private identity  an author, committer or annotated-tag tagger email ending in a configured suffix, or a
                       configured trailer (e.g. `Session:`) in a commit message. No exception passes this.

EXCEPTIONS are machine-local, inside the repo's own .git: `.git/info/outbound-allow` (one regex per line,
matched against a finding) and `.git/info/gitleaksignore` (gitleaks fingerprints). Every push that uses one is
logged and sent to the configured report command, so a self-granted exception is always seen.

CONFIG is a TOML file: `--config PATH`, else ~/.config/outbound-guard/config.toml. There is deliberately no
environment-variable override: it would be an off switch any process could flip for one push. Without a config
file the guard runs the secret scan and the default tool-file check only. See examples/config.toml.

Modes:
  pre-push (default)      run by the `pre-push` hook with git's stdin
  --range <repo> <revs>   scan an explicit revision range (no secret scan; measurement, tests)
  --audit                 list repos with a remote whose push path does not reach this guard
  --wrap-hooks <repo>     put the guard in front of a repo's own hooks folder (husky...), machine-local only
  --version
Exit 0 = clean, 1 = findings (push refused), 2 = guard error (push refused: fails closed).
"""
import functools
import glob
import os
import re
import subprocess
import sys
import time

try:
    import tomllib
except ModuleNotFoundError:                                   # Python < 3.11
    tomllib = None

__version__ = "0.1.0"

ZERO = "0" * 40
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(os.path.expanduser("~"), ".config", "outbound-guard", "config.toml")
BUNDLED_GITLEAKS = os.path.join(HERE, "gitleaks-default.toml")
DEFAULT_TOOL_FILES = r"(?:^|/)(?:\.gitleaks\.toml|\.gitleaksignore)$"

# A relative path with at least one folder and a file extension. Not the tail of an absolute path,
# a URL or an npm scope (the look-behind), and not a domain (first segment with a dot, see local_hit).
PATH_REF = re.compile(r"(?<![\w/.:@~$%-])((?:\.\.?/)*(?:[A-Za-z0-9_][\w.-]*/)+[\w.-]*\.[A-Za-z][A-Za-z0-9]{0,4})"
                      r"(?![\w/])")
URL = re.compile(r"\b[a-z][a-z0-9+.-]*://\S+|//[\w.-]+\.[a-z]{2,}\S*", re.I)
SKIP_FILES = re.compile(r"(?:^|/)(?:\.gitignore|\.dockerignore|\.npmignore|package-lock\.json|yarn\.lock|"
                        r"pnpm-lock\.yaml|Cargo\.lock|go\.sum|poetry\.lock|uv\.lock)$|\.(?:min\.js|map)$")
LONG_LINE = 2000                     # minified / generated lines: markers still checked, paths not
SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")

# Git sets GIT_DIR (and friends) for hooks run in a worktree; inherited, they make `git -C <other repo>` read
# the pushing repo instead. Every git call here names its repo. Config-location variables are kept (they do not
# point git at a repository).
_KEEP_GIT = ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM")


def _env():
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_") or k in _KEEP_GIT}


# Config values that are paths: made absolute against the folder of the file that sets them (so an included
# file's relative paths keep meaning what they meant there).
PATH_KEYS = [("identities", "ours_files"), ("paths", "workspace_roots"), ("secrets", "config"), ("report", "log"),
             ("report", "state"), ("integrity", "watch"), ("audit", "roots")]


def _abs(base, v):
    return os.path.normpath(os.path.join(base, os.path.expanduser(v))) if v else v


def _merge(a, b):
    """b over a: tables merge, lists concatenate (a first, no duplicates), other values from b."""
    out = dict(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        elif isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = out[k] + [x for x in v if x not in out[k]]
        else:
            out[k] = v
    return out


def _load(path, files):
    """Read one config file and the files it includes (`include = [...]`, read first, then overridden)."""
    if tomllib is None:
        raise RuntimeError("Python 3.11+ is needed to read the config (tomllib)")
    real = os.path.realpath(path)                      # a symlinked config: its real folder
    if real in files:
        raise RuntimeError(f"config include loop at {path}")
    files.append(real)
    try:
        with open(real, "rb") as f:
            data = tomllib.load(f)
    except OSError as e:
        raise RuntimeError(f"cannot read config {path}: {e}") from None
    except tomllib.TOMLDecodeError as e:
        raise RuntimeError(f"bad TOML in {path}: {e}") from None
    base = os.path.dirname(real)
    for sec, key in PATH_KEYS:
        v = data.get(sec, {}).get(key)
        if isinstance(v, list):
            data[sec][key] = [_abs(base, x) for x in v]
        elif isinstance(v, str):
            data[sec][key] = _abs(base, v)
    for t in data.get("markers", {}).get("token_globs", []):
        t["glob"] = _abs(base, t.get("glob", ""))
    merged = {}
    for inc in data.pop("include", []):
        merged = _merge(merged, _load(_abs(base, inc), files))
    return _merge(merged, data)


class Config:
    """The policy. Every value has a safe default; the TOML file (and the files it includes) only adds to it."""

    def __init__(self, path=None, explicit=False):
        self.path = path
        self.files = []
        data = {}
        if path and (explicit or os.path.exists(path)):
            data = _load(path, self.files)
        else:
            self.path = None

        def rx(v, where, flags=0):
            try:
                return re.compile(v, flags)
            except re.error as e:
                raise RuntimeError(f"bad regex in {path} [{where}]: {v!r}: {e}") from None

        ident = data.get("identities", {})
        self.ours = [e for e in ident.get("ours", []) if e]
        for fn in ident.get("ours_files", []):
            try:
                with open(fn) as f:
                    self.ours += [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
            except OSError:
                pass                                       # optional, e.g. a file kept out of version control
        self.private_suffixes = [s.lower() for s in ident.get("private_email_suffixes", []) if s]
        self.private_patterns = [rx(v, "identities.private_email_patterns", re.I)
                                 for v in ident.get("private_email_patterns", []) if v]
        keys = [re.escape(k) for k in ident.get("private_trailers", []) if k]
        self.trailer = re.compile(r"^(?:%s):" % "|".join(keys), re.M) if keys else None
        # a line that is exactly such a key, ':' and ONE id-shaped token, anywhere in the message: git's trailer
        # block is only the last paragraph, so a `---` rule or a squashed paragraph after it would hide the ids.
        # Prose such as "Session: cookies now expire" has spaces in its value and passes.
        self.id_line = (re.compile(r"^[ \t]*(?:%s)[ \t]*:[ \t]*[\w.:-]+[ \t]*$" % "|".join(keys), re.M)
                        if keys else None)

        self.workspace_roots = [r.rstrip("/") for r in data.get("paths", {}).get("workspace_roots", [])]
        mk = data.get("markers", {})
        self.markers = [(rx(m["regex"], "markers"), m.get("label", "marker")) for m in mk.get("rules", [])]
        # private tokens: the names (without extension) of the files a glob matches, refused as whole words.
        # The token itself is never printed (it may be personal data).
        self.tokens = {}
        for t in mk.get("token_globs", []):
            n = int(t.get("min_length", 8))
            for f in glob.glob(t["glob"]):
                stem = os.path.splitext(os.path.basename(f))[0]
                if len(stem) >= n:
                    self.tokens.setdefault(stem, t.get("label", "a private token"))
        self.tool_files = rx(data.get("tool_files", {}).get("regex", DEFAULT_TOOL_FILES), "tool_files")

        sec = data.get("secrets", {})
        self.gitleaks = os.path.expanduser(sec.get("gitleaks", "gitleaks"))
        self.gitleaks_config = sec.get("config") or BUNDLED_GITLEAKS
        self.secrets_enabled = sec.get("enabled", True)

        rep = data.get("report", {})
        state = os.path.join(os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local",
                                                                               "state"), "outbound-guard")
        self.log = rep.get("log") or os.path.join(state, "log")
        self.state = rep.get("state") or os.path.join(state, "watch-seen")
        self.command = list(rep.get("command", []))
        self.hint = rep.get("hint", "").rstrip()

        integ = data.get("integrity", {})
        self.watch = list(integ.get("watch", []))
        if integ.get("watch_config", True):
            self.watch = self.files + [w for w in self.watch if w not in self.files]
        if integ.get("watch_gitleaks_config", True) and self.gitleaks_config not in self.watch:
            self.watch.append(self.gitleaks_config)

        aud = data.get("audit", {})
        self.audit_roots = aud.get("roots") or [os.path.expanduser("~")]
        self.audit_skip = set(aud.get("skip_dirs", ["node_modules", ".cache", ".npm", ".nvm", "proc"]))


CFG = None                                                 # set by main(); tests may set it directly


def cfg():
    global CFG
    if CFG is None:
        CFG = Config(DEFAULT_CONFIG)
    return CFG


def git(repo, *args, check=True):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, errors="replace", env=_env())
    if check and p.returncode:
        raise RuntimeError(f"git {' '.join(args)}: {p.stderr.strip()[:300]}")
    return p.stdout


def info_file(repo, name):
    gd = git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()
    return os.path.join(gd, "info", name)


def allow_patterns(repo):
    f = info_file(repo, "outbound-allow")
    if not os.path.exists(f):
        return []
    try:
        return [re.compile(l.strip()) for l in open(f) if l.strip() and not l.lstrip().startswith("#")]
    except re.error as e:
        raise RuntimeError(f"bad regex in {f}: {e}") from None


def private_email(em):
    """check 4: an address ending in a configured suffix or matching a configured pattern, any case, a trailing DNS
    dot or space ignored."""
    em = em.strip().rstrip(".").lower()
    return any(em.endswith(s) for s in cfg().private_suffixes) or any(p.search(em) for p in cfg().private_patterns)


def tree_suffixes(repo, tips):
    """Every path in the pushed tips, and every '/'-suffix of it, so `vendor/x.woff2` resolves
    against `site/vendor/x.woff2` wherever the referring file sits."""
    out = set()
    for t in tips:
        for path in git(repo, "ls-tree", "-r", "--name-only", "-z", t).split("\0"):
            parts = path.split("/")
            for i in range(len(parts)):
                out.add("/".join(parts[i:]))
            for i in range(1, len(parts)):          # folders too: `src/` style refs to a dir
                out.add("/".join(parts[:i]))
    return out


def _inside(d, roots):
    return any(d == r or d.startswith(r + "/") for r in roots)


def local_roots(repo):
    """Folders on this machine where a reference to local material would point: every ancestor of the repo
    inside a workspace root, and the folders one level under each (siblings of the repo and its parents).
    Outside the workspace roots (tool state, caches) is not our material."""
    roots_cfg = cfg().workspace_roots
    if not roots_cfg:
        return []
    # A worktree can sit anywhere (/tmp, a scratch folder): search around the MAIN checkout too.
    main = os.path.dirname(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").strip())
    roots = []
    for start in dict.fromkeys([os.path.abspath(repo), main]):
        d = os.path.dirname(start)
        while _inside(d, roots_cfg):
            if d not in roots:
                roots.append(d)
                try:
                    roots += [e.path for e in os.scandir(d) if e.is_dir(follow_symlinks=False)
                              and e.path not in (start, main) and e.name != ".git"]
                except OSError:
                    pass
            d = os.path.dirname(d)
    return roots


@functools.lru_cache(maxsize=None)
def _repo_is_private(top):
    """A repo with no remote is private material (notes, a workspace that never publishes)."""
    return not git(top, "remote", check=False).strip()


def ours(path):
    """True when `path` is private material: inside a repo with no remote and not ignored there.
    Excludes dependencies and build output (node_modules, .venv: ignored) and third-party clones
    (they have a remote), which are other people's files that merely happen to sit nearby."""
    d = path if os.path.isdir(path) else os.path.dirname(path)
    top = git(d, "rev-parse", "--show-toplevel", check=False).strip()
    if not top or not _repo_is_private(top):
        return False
    return subprocess.run(["git", "-C", top, "check-ignore", "-q", path], capture_output=True, env=_env()).returncode != 0


def norm(ref):
    while ref.startswith("./") or ref.startswith("../"):
        ref = ref.split("/", 1)[1]
    return ref


def outgoing(repo, revs):
    """Yield (sha, message, [(path, added_line)], [new_paths]) per non-merge commit in revs (a list of rev
    specs; their commits are unioned)."""
    shas = []
    for spec in revs:
        shas += [x for x in git(repo, "rev-list", "--no-merges", *spec).split() if x not in shas]
    for sha in shas:
        msg = git(repo, "log", "-1", "--format=%B", sha)
        diff = git(repo, "show", "--format=", "-U0", "--no-color", "--no-ext-diff", "-M", sha)
        lines, new, path, prev = [], [], None, ""
        for l in diff.split("\n"):
            if l.startswith("+++ "):
                path = None if l[4:] == "/dev/null" else l[4:].removeprefix("b/")
                if path and prev == "--- /dev/null":
                    new.append(path)
            elif l.startswith("rename to "):
                new.append(l[len("rename to "):])
            elif l.startswith("+") and path is not None:
                lines.append((path, l[1:]))
            prev = l
        yield sha, msg, lines, new


IDENTITY = "private identity (must not leave this machine)"
TRAILER = "private trailer (must not leave this machine)"


def identity_findings(repo, revs, tips):
    """check 4, merges included; never matched against outbound-allow."""
    c = cfg()
    found, seen = [], set()
    for spec in revs:
        # -c trailer.separators=: so the pushing repo's own separators cannot hide a trailer. One record per commit
        # split on NUL, fields on newline: a message can hold \x01 but never NUL, and %H %ae %ce never a newline.
        # --no-show-signature: log.showSignature would print a signature check before %H.
        for row in git(repo, "-c", "trailer.separators=:", "log", "--no-show-signature", "-z",
                       "--format=%H%n%ae%n%ce%n%(trailers:only,unfold)", *spec).split("\0"):
            sha, ae, ce, body = (row.lstrip("\n").split("\n", 3) + ["", "", ""])[:4]
            if not sha:
                continue
            if not SHA.fullmatch(sha):
                raise RuntimeError(f"check 4: unexpected git log record {sha[:40]!r}")   # fails closed
            if sha in seen:
                continue
            seen.add(sha)
            for role, em in (("author", ae), ("committer", ce)):
                if private_email(em):
                    found.append((sha, IDENTITY, role, em.strip()))
            m = c.trailer.search(body) if c.trailer else None
            if m:
                found.append((sha, TRAILER, "commit message", body[m.start():].split("\n", 1)[0][:120]))
                seen.add("trailer:" + sha)
        if not c.id_line:
            continue
        for row in git(repo, "log", "--no-show-signature", "-z", "--format=%H%n%B", *spec).split("\0"):
            sha, _, msg = row.lstrip("\n").partition("\n")
            if not sha:
                continue
            if not SHA.fullmatch(sha):
                raise RuntimeError(f"check 4: unexpected git log record {sha[:40]!r}")   # fails closed
            if "trailer:" + sha in seen or "line:" + sha in seen:
                continue
            seen.add("line:" + sha)
            m = c.id_line.search(msg)
            if m:
                found.append((sha, TRAILER, "commit message", m.group(0).strip()[:120]))
    for tip in tips:                                 # an annotated tag's tagger (nested tags peeled)
        obj = tip
        while git(repo, "cat-file", "-t", obj, check=False).strip() == "tag":
            raw = git(repo, "cat-file", "tag", obj)
            m = re.search(r"^tagger .*<([^>]*)>", raw, re.M)
            if m and private_email(m.group(1)):
                found.append((tip, IDENTITY, "tagger", m.group(1)))
            nxt = re.search(r"^object ([0-9a-f]+)", raw, re.M)
            if not nxt:
                break
            obj = nxt.group(1)
    return found


TOKEN = re.compile(r"[A-Za-z0-9_-]{4,}")


def token_hits(sha, where, text):
    """Private tokens (markers.token_globs) in a line or message; the token itself is never printed."""
    toks = cfg().tokens
    if not toks:
        return []
    return [(sha, toks[t], where, f"{toks[t]} (not printed)") for t in dict.fromkeys(TOKEN.findall(text)) if t in toks]


def scan(repo, revs, tips):
    """Return (findings, allowed): lists of (sha, kind, where, text); allowed = matched an outbound-allow line."""
    c = cfg()
    allow = allow_patterns(repo)
    tree = tree_suffixes(repo, tips)
    roots = local_roots(repo)

    @functools.lru_cache(maxsize=None)
    def local_hit(ref):
        r = norm(ref)
        if not r or r.split("/")[0].count(".") and not r.startswith("."):
            return None                              # a domain-ish token (github.com/x/y.md)
        segs = r.split("/")
        if any("/".join(segs[i:]) in tree for i in range(len(segs) - 1)):
            return None                              # the repo's own path, maybe written with a prefix
        for root in roots:
            path = os.path.join(root, r)
            if os.path.exists(path) and ours(path):
                return path
        return None

    found = []
    for sha, msg, lines, paths in outgoing(repo, revs):
        for path in paths:
            if c.tool_files.search(path):              # a NEW file in this commit
                found.append((sha, "tool file", path, path))
        for rx, label in c.markers:
            m = rx.search(msg)
            if m:
                found.append((sha, label, "commit message", m.group(0)))
        found += token_hits(sha, "commit message", msg)
        for path, text in lines:
            for rx, label in c.markers:
                m = rx.search(text)
                if m:
                    found.append((sha, label, path, text.strip()[:160]))
            found += token_hits(sha, path, text)
            if not roots or SKIP_FILES.search(path) or len(text) > LONG_LINE:
                continue
            for m in PATH_REF.finditer(URL.sub(" ", text)):
                hit = local_hit(m.group(1))
                if hit:
                    found.append((sha, "pointer to a local file not in the push", path,
                                  f"{m.group(1)}  (exists here: {hit})"))
    keep, allowed, seen = [], [], set()
    for f in found:
        k = (f[1], f[2], f[3])
        if k in seen:
            continue
        seen.add(k)
        (allowed if any(a.search(f[3]) or a.search(f[2]) for a in allow) else keep).append(f)
    return identity_findings(repo, revs, tips) + keep, allowed


def print_block(findings):
    c = cfg()
    print("\noutbound-guard: BLOCKED: this push carries private material out of the workspace.", file=sys.stderr)
    for sha, kind, where, text in findings[:40]:
        print(f"  {sha[:8]}  {kind:42} {where}\n            {text}", file=sys.stderr)
    if len(findings) > 40:
        print(f"  ... and {len(findings) - 40} more", file=sys.stderr)
    sfx = "|".join(re.escape(s) for s in c.private_suffixes) or "@example\\.invalid"
    print(f"""
Fix it in your commits, not with an exception in their repo:
  - A comment or doc points at a local file? Rewrite it so it stands on its own in the published repo, then
    rewrite the commit (amend / rebase) so the history does not carry it.
  - A private identity (author / committer / tagger) or trailer? Rewrite ONLY those commits (set this repo's own
    user.name / user.email first). Authorship: `git rebase -r <base> --exec 'git log -1 --format="%ae%n%ce" |
    grep -qiE "({sfx})\\.?$" && git commit --amend --no-edit --allow-empty --reset-author || true'`.
    Trailers: git filter-repo with a --message-callback that drops them. A tagger: re-create the tag.
    No exception file passes this check.
  - A tool file? Drop it from the commits; never add your tools' config to someone else's repo.
  - A deliberate exception for THIS repo only: one regex per line in .git/info/outbound-allow (stays on this
    machine; every use is logged and reported). Never --no-verify.""", file=sys.stderr)
    if c.hint:
        print(c.hint, file=sys.stderr)


def log(line):
    try:
        os.makedirs(os.path.dirname(cfg().log), exist_ok=True)
        with open(cfg().log, "a") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%S%z ") + line + "\n")
    except OSError:
        pass


def notify(kind, detail):
    """Run the configured report command with kind and detail appended. Monitoring never adds a failure."""
    if not cfg().command:
        return
    try:
        subprocess.run(cfg().command + [kind, detail[:200]], capture_output=True, timeout=30)
    except Exception:                                        # noqa: BLE001
        pass


def our_emails(repo, fresh):
    """Who 'we' are in this repo: its effective user.email, the global one, the configured addresses, the
    private-identity suffixes, and the authors of the commits on no remote."""
    c = cfg()
    em = {git(repo, "config", "user.email", check=False).strip(),
          git(repo, "config", "--global", "user.email", check=False).strip(), *c.private_suffixes, *c.ours}
    for spec in fresh:
        em |= set(git(repo, "log", "--format=%ae", *spec).split())
    return sorted(e for e in em if e)


def judged_specs(repo, lsha, rsha, remote):
    """Rev specs whose union is what this ref's push is judged on (see WHICH COMMITS)."""
    known = rsha != ZERO and subprocess.run(["git", "-C", repo, "cat-file", "-e", rsha + "^{commit}"],
                                            capture_output=True, env=_env()).returncode == 0
    base = [f"{rsha}..{lsha}"] if known else [lsha, "--not", f"--remotes={remote}"]
    fresh = [[f"{rsha}..{lsha}", "--not", "--remotes"] if known else [lsha, "--not", "--remotes"]]
    authors = [f"--author={e}" for e in our_emails(repo, fresh)]
    return fresh + ([base + ["-F", "-i"] + authors] if authors else [])     # emails are case-insensitive


def gitleaks(repo, specs, ignore, quiet=False):
    """Run gitleaks on each spec with the guard's config. Returns the number of specs with findings.
    Exit 3 = findings (our --exit-code); anything else non-zero = could not run -> RuntimeError (fails closed)."""
    c = cfg()
    hits = 0
    for spec in specs:
        cmd = [c.gitleaks, "git", "--no-banner", "--redact", "--exit-code", "3", "--config", c.gitleaks_config,
               "--ignore-gitleaks-allow", "--gitleaks-ignore-path", ignore, "--log-opts", " ".join(spec), repo]
        try:
            p = subprocess.run(cmd + ([] if quiet else ["-v"]), capture_output=quiet, text=True, env=_env())
        except OSError as e:
            raise RuntimeError(f"gitleaks could not start ({c.gitleaks}): {e}") from None
        if p.returncode == 3:
            hits += 1
        elif p.returncode:
            raise RuntimeError(f"gitleaks could not run (exit {p.returncode}) with config {c.gitleaks_config}: "
                               "fix that file")
    return hits


def watch_check():
    """The guard's own config (and anything listed under [integrity] watch) gates every push, so changing it
    must never be silent. For each watched file inside a git work tree: an UNCOMMITTED edit refuses every push
    (commit it, so the change has a reviewable history), and the first push after a committed change reports
    it. Returns an error string, or None."""
    c = cfg()
    try:
        seen = dict(l.rstrip("\n").split("\t", 1) for l in open(c.state) if "\t" in l)
    except OSError:
        seen = {}
    changed = False
    for f in c.watch:
        top = git(os.path.dirname(f), "rev-parse", "--show-toplevel", check=False).strip() \
            if os.path.isdir(os.path.dirname(f)) else ""
        if not top:
            continue
        rel = os.path.relpath(os.path.realpath(f), os.path.realpath(top))
        if git(top, "status", "--porcelain", "--", rel).strip():
            return (f"uncommitted change to the scanner config ({f}). Commit it first (it gates every push on "
                    "this machine, so every change is reviewed), then push again.")
        head = git(top, "log", "-1", "--format=%h %s", "--", rel).strip()
        if seen.get(f) != head:
            if f in seen:
                notify("config-changed", f"scanner config changed: {rel}: {head}; check it does not hide real secrets")
                log(f"CONFIG-CHANGED {f} {head}")
            seen[f] = head
            changed = True
    if changed:
        try:
            os.makedirs(os.path.dirname(c.state), exist_ok=True)
            with open(c.state, "w") as fh:
                fh.writelines(f"{k}\t{v}\n" for k, v in sorted(seen.items()))
        except OSError:
            pass
    return None


def pre_push(remote, url):
    c = cfg()
    repo = git(".", "rev-parse", "--show-toplevel").strip()
    err = watch_check()
    if err:
        log(f"BLOCK {repo} -> {url} {err[:80]}")
        notify("config-uncommitted", err)
        print(f"\noutbound-guard: BLOCKED: {err}", file=sys.stderr)
        return 1
    findings, allowed, specs = [], [], []
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        _lref, lsha, _rref, rsha = parts
        if lsha == ZERO:
            continue                                 # deleting a remote branch carries nothing
        sp = judged_specs(repo, lsha, rsha, remote)
        specs += sp
        f, a = scan(repo, sp, [lsha])
        findings += f
        allowed += a
    secret = 0
    if c.secrets_enabled and specs:
        ignore = info_file(repo, "gitleaksignore")
        print(f"outbound-guard: secret scan of the outgoing commits of {repo}", file=sys.stderr)
        secret = gitleaks(repo, specs, ignore if os.path.exists(ignore) else os.devnull)
        if not secret and os.path.exists(ignore) and os.path.getsize(ignore):
            if gitleaks(repo, specs, os.devnull, quiet=True):
                allowed.append(("-", "gitleaks finding ignored", ".git/info/gitleaksignore", "fingerprint exception"))
    for sha, kind, where, text in allowed:
        log(f"EXCEPTION {repo} -> {url} {kind}: {where} {text[:120]}")
    if allowed and not findings and not secret:
        notify("exception", f"push from {repo} to {url} used {len(allowed)} machine-local exception(s); "
                            "check them, promote a recurring one to the guard's config")
    log(f"{'BLOCK' if findings or secret else 'pass '} {repo} -> {url} findings={len(findings)} secrets={secret}")
    if findings:
        print_block(findings)
    if secret:
        print(f"""
outbound-guard: BLOCKED: gitleaks found a possible secret above.
  A real secret: remove it and rewrite the commit (it must never reach the remote).
  A false positive: add its Fingerprint line to .git/info/gitleaksignore (this machine only; logged and reported),
  or, if it will recur across repos, allow it in the guard's gitleaks config ({c.gitleaks_config}).
  Never a file in this repo.""", file=sys.stderr)
    if not findings and not secret:
        print("outbound-guard: clean, proceeding.", file=sys.stderr)
    return 1 if findings or secret else 0


def _calls_guard(hook):
    try:
        with open(hook, errors="replace") as f:
            text = f.read()
    except OSError:
        return False
    return "outbound_guard" in text or "outbound-guard" in text


def reaches_guard(repo):
    """True when a push from `repo` runs this guard: no local core.hooksPath and the global hooks folder's
    pre-push is (or calls) this guard, or a local pre-push that calls it. Used by --audit, and usable by any
    wrapper that wants to refuse a push from a repo whose hooks skip the guard (husky, a fresh clone, a re-init)."""
    hp = git(repo, "config", "--local", "core.hooksPath", check=False).strip()
    if not hp:
        # --includes: a global config that includes another file (one per tool or identity) is what git push uses
        g = git(repo, "config", "--global", "--includes", "core.hooksPath", check=False).strip()
        if not g:
            return False
        hook = os.path.join(os.path.expanduser(g), "pre-push")
        return os.path.realpath(hook) == os.path.realpath(os.path.join(HERE, "pre-push")) or _calls_guard(hook)
    if not os.path.isabs(os.path.expanduser(hp)):
        return False                    # relative: resolves per worktree, and a worktree runs no hook at all
    return _calls_guard(os.path.join(os.path.expanduser(hp), "pre-push"))


def wrap_hooks(repo, config_arg):
    """Put the guard in front of a repo's OWN hooks (husky and the like) without touching a tracked file:
    a machine-local hooks folder in .git/info/outbound-hooks/ forwards every hook to the original folder, and
    its pre-push runs this guard first. core.hooksPath points at it; the original is kept in ORIGINAL.
    If a tool resets core.hooksPath later (husky's `prepare` on npm install), --audit lists the repo again."""
    top = git(repo, "rev-parse", "--show-toplevel").strip()
    hp = git(top, "config", "--local", "core.hooksPath", check=False).strip()
    dest = info_file(top, "outbound-hooks")
    if hp and not os.path.isabs(hp) and os.path.realpath(os.path.join(top, hp)) == os.path.realpath(
            os.path.join(git(top, "rev-parse", "--path-format=absolute", "--git-common-dir").strip(), "hooks")) \
            and _calls_guard(os.path.join(top, hp, "pre-push")):
        git(top, "config", "--local", "core.hooksPath", os.path.join(top, hp))   # already guarded: just make it absolute
        print(f"{top}: core.hooksPath made absolute ({hp}), so worktrees run the same hooks")
        return 0
    if not hp or os.path.realpath(os.path.join(top, hp)) == os.path.realpath(dest):
        print(f"{top}: nothing to wrap (core.hooksPath {'unset: the global hook runs' if not hp else 'already wrapped'})")
        return 0
    orig = os.path.realpath(hp if os.path.isabs(hp) else os.path.join(top, hp))
    os.makedirs(dest, exist_ok=True)
    for f in os.listdir(dest):
        os.remove(os.path.join(dest, f))
    names = [n for n in os.listdir(orig) if os.path.isfile(os.path.join(orig, n))
             and os.access(os.path.join(orig, n), os.X_OK)] if os.path.isdir(orig) else []
    for n in names:
        if n != "pre-push":
            with open(os.path.join(dest, n), "w") as f:
                f.write(f'#!/bin/sh\n# Forwarder made by outbound_guard.py --wrap-hooks\nexec "{orig}/{n}" "$@"\n')
    guard = os.path.abspath(__file__)
    conf = f' --config "{os.path.abspath(config_arg)}"' if config_arg else ""
    with open(os.path.join(dest, "pre-push"), "w") as f:
        f.write(f"""#!/bin/sh
# Made by outbound_guard.py --wrap-hooks: the outbound guard, then the repo's own pre-push (if any).
input=$(cat)
printf '%s\\n' "$input" | python3 "{guard}"{conf} "$@" || exit 1
if [ -x "{orig}/pre-push" ]; then printf '%s\\n' "$input" | "{orig}/pre-push" "$@" || exit 1; fi
""")
    for n in os.listdir(dest):
        os.chmod(os.path.join(dest, n), 0o755)
    with open(os.path.join(dest, "ORIGINAL"), "w") as f:
        f.write(hp + "\n")
    git(top, "config", "--local", "core.hooksPath", dest)
    log(f"WRAP {top}: core.hooksPath {hp} -> {dest} ({len(names)} hook(s) forwarded)")
    print(f"{top}: wrapped {hp} ({len(names)} hook(s) forwarded); pushes now run the outbound guard first")
    return 0


def audit():
    """Repos with a remote whose push path skips this guard."""
    c = cfg()
    bad = []
    for top in c.audit_roots:
        for root, dirs, _ in os.walk(top):
            dirs[:] = [d for d in dirs if d not in c.audit_skip]
            if ".git" in dirs:
                dirs.remove(".git")
                if git(root, "remote", check=False).strip() and not reaches_guard(root):
                    bad.append(root)
    for b in bad:
        print("outbound-guard audit: push path skips the guard:", b)
    return 1 if bad else 0


def main(argv=None):
    global CFG
    a = list(sys.argv[1:] if argv is None else argv)
    config_arg = None
    if a[:1] == ["--config"]:
        if len(a) < 2:
            print("outbound-guard: --config needs a path", file=sys.stderr)
            return 2
        config_arg, a = a[1], a[2:]
    if a[:1] == ["--version"]:
        print(f"outbound-guard {__version__}")
        return 0
    try:
        CFG = Config(config_arg, explicit=True) if config_arg else Config(DEFAULT_CONFIG)
        if a[:1] == ["--audit"]:
            return audit()
        if a[:1] == ["--wrap-hooks"]:
            return wrap_hooks(a[1] if len(a) > 1 else ".", config_arg)
        if a[:1] == ["--range"]:
            repo, revs = a[1], a[2:]
            tip = git(repo, "rev-parse", [r for r in revs if not r.startswith("-")][-1].split("..")[-1]).strip()
            f, _ = scan(repo, [revs], [tip])
            for sha, kind, where, text in f:
                print(f"{sha[:8]}\t{kind}\t{where}\t{text}")
            return 1 if f else 0
        return pre_push(a[0] if a else "origin", a[1] if len(a) > 1 else "")
    except Exception as e:                                       # noqa: BLE001
        print(f"outbound-guard: ERROR, push refused (fails closed): {e}\n"
              f"  The guard itself failed: {os.path.abspath(__file__)}", file=sys.stderr)
        if CFG is not None:
            log(f"ERROR {e}")
            notify("crash", str(e))
        return 2


if __name__ == "__main__":
    sys.exit(main())
