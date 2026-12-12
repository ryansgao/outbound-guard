"""End-to-end tests: real pushes from throwaway repos into throwaway bare remotes, through the real hook.

Run from the repo root:  python3 -m unittest discover -s tests -v
Needs git and Python 3.11+. The secret-scan tests need gitleaks on PATH (or in ~/.local/bin); without it they
are skipped, unless OUTBOUND_GUARD_REQUIRE_GITLEAKS=1, which turns a missing gitleaks into a failure.
Nothing outside a temporary folder is read or written: the tests use their own global git config and never
the user's own hooks, config or state.
"""
import os
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(ROOT, "outbound_guard.py")
sys.path.insert(0, ROOT)
import outbound_guard  # noqa: E402

GITLEAKS = shutil.which("gitleaks") or next(
    (p for p in [os.path.expanduser("~/.local/bin/gitleaks")] if os.access(p, os.X_OK)), None)
if os.environ.get("OUTBOUND_GUARD_REQUIRE_GITLEAKS") == "1" and not GITLEAKS:
    raise SystemExit("gitleaks is required (OUTBOUND_GUARD_REQUIRE_GITLEAKS=1) but was not found")
needs_gitleaks = unittest.skipUnless(GITLEAKS, "gitleaks not installed")

HEX = "0123456789abcdef"
ALNUM = string.ascii_letters + string.digits
AGENT = "Bot <bot@agents.invalid>"


def rnd(chars, n):
    return "".join(random.choices(chars, k=n))


def run(*cmd, cwd=None, env=None, stdin=None):
    p = subprocess.run(cmd, cwd=cwd, env=env, input=stdin, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def g(repo, *args, env=None):
    rc, out = run("git", "-C", repo, *args, env=env)
    if rc:
        raise AssertionError(f"git {' '.join(args)} failed: {out}")
    return out


def write_config(path, w, **over):
    gl = over.get("gitleaks_config", os.path.join(w, "gitleaks.toml"))
    path_dir = os.path.dirname(path)
    os.makedirs(path_dir, exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(f"""\
            [identities]
            ours = ["owner@example.invalid"]
            private_email_suffixes = ["@agents.invalid"]
            private_trailers = ["Session", "Agent-Run", "Worker"]

            [paths]
            workspace_roots = ["{w}/ws"]

            [markers]
            rules = [
              {{ regex = '/home/alice(?![\\w-])', label = "a home-directory path" }},
              {{ regex = 'intranet\\.example\\.com', label = "an internal hostname" }},
            ]

            [tool_files]
            regex = '(?:^|/)(?:\\.gitleaks\\.toml|\\.gitleaksignore|CLAUDE\\.md)$|(?:^|/)\\.(?:claude|cursor)/'

            [secrets]
            gitleaks = "{GITLEAKS or 'gitleaks'}"
            config = "{gl}"
            enabled = {"true" if GITLEAKS else "false"}

            [report]
            log = "{w}/state/log"
            state = "{over.get('state', w + '/state/watch-seen')}"
            command = ["{sys.executable}", "-c", "import sys; open(sys.argv[1], 'a').write(sys.argv[2] + ' ' + sys.argv[3] + '\\\\n')", "{w}/events.log"]

            [audit]
            roots = ["{w}/ws/r"]
            """))


def write_hook(folder, config):
    os.makedirs(folder, exist_ok=True)
    hook = os.path.join(folder, "pre-push")
    with open(hook, "w") as f:
        f.write(f'#!/bin/sh\nexec "{sys.executable}" "{ENGINE}" --config "{config}" "$@"\n')
    os.chmod(hook, 0o755)
    return folder


class Guard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = w = os.path.realpath(tempfile.mkdtemp(prefix="og-test-"))
        with open(f"{w}/gitconfig", "w") as f:
            f.write("[init]\n\tdefaultBranch = main\n[protocol \"file\"]\n\tallow = always\n"
                    "[advice]\n\tdetachedHead = false\n")
        cls.saved_env = dict(os.environ)
        os.environ.update(GIT_CONFIG_GLOBAL=f"{w}/gitconfig", GIT_CONFIG_NOSYSTEM="1")
        for k in list(os.environ):
            if k.startswith("GIT_") and k not in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"):
                del os.environ[k]
        if GITLEAKS:
            os.environ["PATH"] = os.path.dirname(GITLEAKS) + os.pathsep + os.environ.get("PATH", "")
        shutil.copy(os.path.join(ROOT, "examples", "gitleaks.toml"), f"{w}/gitleaks.toml")
        # The private workspace: a repo with no remote holding a notes file.
        ws = f"{w}/ws"
        os.makedirs(f"{ws}/notes")
        os.makedirs(f"{ws}/r")
        g(ws, "init", "-q")
        with open(f"{ws}/notes/house-style.md", "w") as f:
            f.write("private layout rules\n")
        g(ws, "add", "notes")
        g(ws, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qm", "notes")
        write_config(f"{w}/config.toml", w)
        cls.hooks = write_hook(f"{w}/hooks", f"{w}/config.toml")

    @classmethod
    def tearDownClass(cls):
        os.environ.clear()
        os.environ.update(cls.saved_env)
        shutil.rmtree(cls.w, ignore_errors=True)

    # helpers ---------------------------------------------------------------------------------------------
    def repo(self, name):
        return f"{self.w}/ws/r/{name}"

    def fresh(self, name, hooks=None):
        """A repo with one clean commit already on its remote."""
        r, bare = self.repo(name), f"{self.w}/remotes/{name}.git"
        g(self.w, "init", "-q", "--bare", bare)
        g(self.w, "init", "-q", r)
        for k, v in (("user.email", "t@example.invalid"), ("user.name", "t"),
                     ("core.hooksPath", hooks or self.hooks)):
            g(r, "config", k, v)
        g(r, "remote", "add", "origin", bare)
        self.put(name, "README.md", "# demo\n")
        self.commit(name, "init")
        rc, out = self.push(name)
        self.assertEqual(rc, 0, out)
        return r

    def put(self, name, path, text):
        p = os.path.join(self.repo(name), path)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)

    def commit(self, name, msg, *extra, env=None):
        g(self.repo(name), "add", "-A")
        e = None
        if env:
            e = dict(os.environ, **env)
        g(self.repo(name), "commit", "-qm", msg, *extra, env=e)

    def push(self, name, *refs, remote="origin", cwd=None):
        return run("git", "-C", cwd or self.repo(name), "push", remote, *(refs or ("main",)))

    def assertPass(self, res):
        self.assertEqual(res[0], 0, res[1])

    def assertBlock(self, res, needle=None):
        self.assertNotEqual(res[0], 0, res[1])
        if needle:
            self.assertIn(needle, res[1])

    def events(self):
        try:
            with open(f"{self.w}/events.log") as f:
                return f.read()
        except OSError:
            return ""

    def clear_events(self):
        open(f"{self.w}/events.log", "w").close()

    # secret scan -----------------------------------------------------------------------------------------
    @needs_gitleaks
    def test_secrets(self):
        addr, priv = "0x" + rnd(HEX, 40), "0x" + rnd(HEX, 64)
        pat = "ghp_" + rnd(ALNUM, 36)
        cases = [
            ("a", "q.sql", f"SELECT * FROM t WHERE token_address = '{addr}'\n", True),
            ("b", "k.py", f'private_key = "{priv}"\n', False),
            ("c", "t.py", f'token = "{pat}"\n', False),
            ("d", ".env.example", f"AWS_KEY=AKIA{rnd('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 16)}\n", False),
            ("f", "mix.py", f'tokens = ["{addr}", "{pat}"]\n', False),
            ("g", "k.py", f'api_key = "{addr}{rnd(HEX, 24)}"\n', False),
            ("h", "t.py", f'token = "{pat}"  # gitleaks:allow\n', False),
        ]
        for name, path, text, ok in cases:
            with self.subTest(name):
                self.fresh("s" + name)
                self.put("s" + name, path, text)
                self.commit("s" + name, name)
                (self.assertPass if ok else self.assertBlock)(self.push("s" + name))

    @needs_gitleaks
    def test_in_repo_gitleaks_config_is_inert(self):
        self.fresh("si")
        self.put("si", ".gitleaks.toml", '[allowlist]\npaths = [".*"]\n')
        self.put("si", ".gitleaksignore", ".*\n")
        self.put("si", "t.py", f'token = "ghp_{rnd(ALNUM, 36)}"\n')
        self.commit("si", "cfg")
        self.assertBlock(self.push("si"), "gitleaks found a possible secret")

    @needs_gitleaks
    def test_secret_branches(self):
        self.fresh("sj")
        g(self.repo("sj"), "checkout", "-qb", "new")
        self.put("sj", "t.py", f'token = "ghp_{rnd(ALNUM, 36)}"\n')
        self.commit("sj", "newbranch")
        self.assertBlock(self.push("sj", "new"))
        # a secret on an unpushed local branch does not block main
        self.fresh("sk")
        g(self.repo("sk"), "checkout", "-qb", "side")
        self.put("sk", "t.py", f'token = "ghp_{rnd(ALNUM, 36)}"\n')
        self.commit("sk", "side")
        g(self.repo("sk"), "checkout", "-q", "main")
        self.put("sk", "README.md", "# demo\nmore\n")
        self.commit("sk", "clean")
        self.assertPass(self.push("sk"))
        # a secret in an earlier outgoing commit
        self.fresh("sl")
        self.put("sl", "t.py", f'token = "ghp_{rnd(ALNUM, 36)}"\n')
        self.commit("sl", "s1")
        self.put("sl", "x.md", "ok\n")
        self.commit("sl", "s2")
        self.assertBlock(self.push("sl"))

    @needs_gitleaks
    def test_commit_on_another_remote_still_scanned(self):
        r = self.fresh("su")
        self.put("su", "t.py", f'token = "ghp_{rnd(ALNUM, 36)}"\n')
        self.commit("su", "leak")
        fork = f"{self.w}/remotes/su-fork.git"
        g(self.w, "init", "-q", "--bare", fork)
        g(fork, "fetch", "-q", r, "main:main")
        g(r, "remote", "add", "fork", fork)
        g(r, "fetch", "-q", "fork")
        self.assertBlock(self.push("su"))

    @needs_gitleaks
    def test_gitleaksignore_exception_is_reported(self):
        self.fresh("fp")
        self.put("fp", "t.py", f'token = "ghp_{rnd(ALNUM, 36)}"\n')
        self.commit("fp", "fpos")
        rc, out = self.push("fp")
        self.assertNotEqual(rc, 0)
        fps = [re.sub(r"\x1b\[[0-9;]*m", "", m) for m in re.findall(r"Fingerprint:\s*(\S+)", out)]
        self.assertTrue(fps, out)
        with open(f"{self.repo('fp')}/.git/info/gitleaksignore", "w") as f:
            f.write("\n".join(fps) + "\n")
        self.clear_events()
        self.assertPass(self.push("fp"))
        self.assertIn("exception", self.events())

    # local material --------------------------------------------------------------------------------------
    def test_pointer_to_local_notes_blocked(self):
        self.fresh("m")
        self.put("m", "app.css", "/* layout rules: ../notes/house-style.md */\n")
        self.commit("m", "ptr")
        self.assertBlock(self.push("m"), "notes/house-style.md")

    def test_pointer_to_own_file_passes(self):
        self.fresh("n")
        self.put("n", "docs/guide.md", "x\n")
        self.put("n", "README.md", "see docs/guide.md\n")
        self.commit("n", "own")
        self.assertPass(self.push("n"))

    def test_url_containing_the_path_passes(self):
        self.fresh("su2")
        self.put("su2", "README.md", "see https://example.com/notes/house-style.md\n")
        self.commit("su2", "url")
        self.assertPass(self.push("su2"))

    def test_marker_in_line_blocked(self):
        self.fresh("o")
        self.put("o", "run.sh", "cd /home/alice/work && make\n")
        self.commit("o", "home")
        self.assertBlock(self.push("o"), "a home-directory path")

    def test_marker_in_commit_message_blocked(self):
        self.fresh("q")
        self.put("q", "a.md", "x\n")
        self.commit("q", "Fix the login on intranet.example.com")
        self.assertBlock(self.push("q"), "an internal hostname")

    def test_new_tool_file_blocked(self):
        self.fresh("p")
        self.put("p", ".claude/settings.json", "{}\n")
        self.commit("p", "claude")
        self.assertBlock(self.push("p"), "tool file")

    # private identities ----------------------------------------------------------------------------------
    def test_private_author_blocked_and_not_allowable(self):
        self.fresh("ag1")
        self.put("ag1", "a.md", "x\n")
        self.commit("ag1", "fix", f"--author={AGENT}")
        self.assertBlock(self.push("ag1"), "private identity")
        with open(f"{self.repo('ag1')}/.git/info/outbound-allow", "w") as f:
            f.write(".*\n")
        self.assertBlock(self.push("ag1"), "private identity")

    def test_private_committer_blocked(self):
        self.fresh("ag2")
        self.put("ag2", "a.md", "x\n")
        self.commit("ag2", "fix", env={"GIT_COMMITTER_NAME": "Bot", "GIT_COMMITTER_EMAIL": "bot@agents.invalid"})
        self.assertBlock(self.push("ag2"))

    def test_private_merge_commit_blocked(self):
        r = self.fresh("ag3")
        g(r, "checkout", "-qb", "side")
        self.put("ag3", "s.md", "x\n")
        self.commit("ag3", "side")
        g(r, "checkout", "-q", "main")
        bot = {"GIT_AUTHOR_NAME": "Bot", "GIT_AUTHOR_EMAIL": "bot@agents.invalid",
               "GIT_COMMITTER_NAME": "Bot", "GIT_COMMITTER_EMAIL": "bot@agents.invalid"}
        g(r, "merge", "-q", "--no-ff", "side", "-m", "merge", env=dict(os.environ, **bot))
        self.assertBlock(self.push("ag3"))

    def test_private_commit_on_another_remote_blocked(self):
        for name, author in (("ag4", AGENT), ("ag8", "B <Bot@Agents.Invalid>")):
            with self.subTest(name):
                r = self.fresh(name)
                self.put(name, "a.md", "x\n")
                self.commit(name, "fix", f"--author={author}")
                fork = f"{self.w}/remotes/{name}-fork.git"
                g(self.w, "init", "-q", "--bare", fork)
                g(fork, "fetch", "-q", r, "main:main")
                g(r, "remote", "add", "fork", fork)
                g(r, "fetch", "-q", "fork")
                self.assertBlock(self.push(name))

    def test_trailing_dot_address_blocked(self):
        self.fresh("ag9")
        self.put("ag9", "a.md", "x\n")
        self.commit("ag9", "fix", "--author=B <bot@agents.invalid.>")
        self.assertBlock(self.push("ag9"))

    def test_trailers(self):
        cases = [
            ("ag6", "fix\n\nSession: 0b1c-sess\nWorker: w-12", False),
            ("ag10", "worker: drain queue\n\nSession: cookies now expire after 30 min\n\nmore text", True),
            ("ag11", "Add notes\n\nSummary.\n\nSession: s-42\nAgent-Run: 0b1c2d3e-aaaa\n\n---\nTested: by hand", False),
            ("ag12", "agent change\n\nSession: s-1\n\nhuman follow-up", False),
        ]
        for name, msg, ok in cases:
            with self.subTest(name):
                self.fresh(name)
                self.put(name, "a.md", "x\n")
                self.commit(name, msg)
                (self.assertPass if ok else self.assertBlock)(self.push(name))

    def test_repo_trailer_separators_cannot_hide_a_trailer(self):
        r = self.fresh("ag13")
        g(r, "config", "trailer.separators", "#")
        self.put("ag13", "a.md", "x\n")
        self.commit("ag13", "fix\n\nSession: s-7")
        self.assertBlock(self.push("ag13"))

    def test_annotated_tag_by_private_tagger_blocked(self):
        r = self.fresh("ag7")
        g(r, "-c", "user.name=Bot", "-c", "user.email=bot@agents.invalid", "tag", "-a", "v1", "-m", "rel")
        self.assertBlock(self.push("ag7", "v1"))

    def test_crafted_message_cannot_hide_private_author(self):
        r = self.fresh("ag14")
        self.put("ag14", "a.md", "x\n")
        self.commit("ag14", "fix", f"--author={AGENT}")
        sha = g(r, "rev-parse", "HEAD").strip()
        self.put("ag14", "b.md", "y\n")
        self.commit("ag14", f"human\n\nNote: x\x01{sha}\x01y")
        self.assertBlock(self.push("ag14"))

    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_signed_human_commit_passes(self):
        r = self.fresh("ag15")
        key = f"{self.w}/ag15.key"
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        with open(key + ".pub") as pub, open(f"{self.w}/ag15.allowed", "w") as f:
            f.write("t@example.invalid " + pub.read())
        for k, v in (("gpg.format", "ssh"), ("user.signingkey", key),
                     ("gpg.ssh.allowedSignersFile", f"{self.w}/ag15.allowed"), ("log.showSignature", "true")):
            g(r, "config", k, v)
        self.put("ag15", "a.md", "x\n")
        self.commit("ag15", "signed human change", "-S")
        self.assertPass(self.push("ag15"))

    def test_human_push_passes(self):
        self.fresh("ag5")
        self.put("ag5", "a.md", "x\n")
        self.commit("ag5", "human")
        self.assertPass(self.push("ag5"))

    # worktrees -------------------------------------------------------------------------------------------
    def test_worktrees(self):
        r = self.fresh("wt")
        tree = self.repo("wt-tree")
        g(r, "worktree", "add", "-q", "-b", "side", tree, "HEAD")
        with open(f"{tree}/app.css", "w") as f:
            f.write("/* ../notes/house-style.md */\n")
        g(tree, "add", "app.css")
        g(tree, "commit", "-qm", "ptr")
        self.assertBlock(run("git", "-C", tree, "push", "origin", "side"), "notes/house-style.md")
        far = tempfile.mkdtemp(prefix="og-far-")
        try:
            g(r, "worktree", "add", "-q", "-b", "far", f"{far}/tree", "HEAD")
            with open(f"{far}/tree/app.css", "w") as f:
                f.write("/* ../notes/house-style.md */\n")
            g(f"{far}/tree", "add", "app.css")
            g(f"{far}/tree", "commit", "-qm", "ptr")
            self.assertBlock(run("git", "-C", f"{far}/tree", "push", "origin", "far"))
        finally:
            g(r, "worktree", "remove", "--force", f"{far}/tree")
            shutil.rmtree(far, ignore_errors=True)

    def test_relative_hooks_path_counts_as_unguarded(self):
        r = self.fresh("rel")
        self.assertTrue(outbound_guard.reaches_guard(r))
        g(r, "config", "core.hooksPath", ".git/hooks")
        self.assertFalse(outbound_guard.reaches_guard(r))
        g(r, "config", "core.hooksPath", self.hooks)

    def test_global_hooks_path_through_an_include_counts(self):
        r = self.fresh("inc-g")
        g(r, "config", "--unset", "core.hooksPath")
        hooks = f"{self.w}/global-hooks"
        os.makedirs(hooks, exist_ok=True)
        os.symlink(os.path.join(ROOT, "pre-push"), f"{hooks}/pre-push")
        with open(f"{self.w}/base.gitconfig", "w") as f:
            f.write(f"[core]\n\thooksPath = {hooks}\n")
        with open(f"{self.w}/tool.gitconfig", "w") as f:
            f.write(f"[include]\n\tpath = {self.w}/base.gitconfig\n")
        old = os.environ["GIT_CONFIG_GLOBAL"]
        os.environ["GIT_CONFIG_GLOBAL"] = f"{self.w}/tool.gitconfig"
        try:
            self.assertTrue(outbound_guard.reaches_guard(r))
        finally:
            os.environ["GIT_CONFIG_GLOBAL"] = old
            g(r, "config", "core.hooksPath", self.hooks)

    # teammate history ------------------------------------------------------------------------------------
    def team(self, name):
        """A teammate's repo with CLAUDE.md and a secret in its history, cloned as ours."""
        t, bare, r = f"{self.w}/team/{name}", f"{self.w}/remotes/{name}-team.git", self.repo(name)
        g(self.w, "init", "-q", "--bare", bare)
        g(self.w, "init", "-q", t)
        with open(f"{t}/CLAUDE.md", "w") as f:
            f.write("# Team notes for agents\n")
        with open(f"{t}/old.py", "w") as f:
            f.write(f'token = "ghp_{rnd(ALNUM, 36)}"\n')
        g(t, "add", "-A")
        g(t, "-c", "user.email=mate@example.invalid", "-c", "user.name=mate", "commit", "-qm", "team")
        g(bare, "fetch", "-q", t, "main:main")           # the teammate's own publish, not a push of ours
        g(self.w, "clone", "-q", bare, r)
        for k, v in (("user.email", "t@example.invalid"), ("user.name", "t"), ("core.hooksPath", self.hooks)):
            g(r, "config", k, v)
        return r

    def test_teammate_history_never_blocks_us(self):
        r = self.team("tw")
        self.put("tw", "fix.md", "a fix\n")
        self.commit("tw", "ours")
        raw = f"{self.w}/remotes/tw-raw.git"
        g(self.w, "init", "-q", "--bare", raw)
        self.assertPass(run("git", "-C", r, "push", raw, "main"))
        r = self.team("ty")
        self.put("ty", "fix.md", "a fix\n")
        self.commit("ty", "ours")
        fork = f"{self.w}/remotes/ty-fork.git"
        g(self.w, "init", "-q", "--bare", fork)
        g(r, "remote", "add", "fork", fork)
        self.assertPass(self.push("ty", remote="fork"))

    def test_editing_existing_tool_file_passes_adding_one_blocks(self):
        self.team("tz")
        with open(f"{self.repo('tz')}/CLAUDE.md", "a") as f:
            f.write("\nRun the tests before a PR.\n")
        self.commit("tz", "edit")
        self.assertPass(self.push("tz"))
        self.team("tzz")
        self.put("tzz", "sub/CLAUDE.md", "x\n")
        self.commit("tzz", "add")
        self.assertBlock(self.push("tzz"), "tool file")

    # exceptions and failures -----------------------------------------------------------------------------
    def test_outbound_allow_exception_is_reported(self):
        self.fresh("r2")
        self.put("r2", "app.css", "/* ../notes/house-style.md */\n")
        self.commit("r2", "ptr")
        with open(f"{self.repo('r2')}/.git/info/outbound-allow", "w") as f:
            f.write("house-style\\.md\n")
        self.clear_events()
        self.assertPass(self.push("r2"))
        self.assertIn("exception", self.events())

    def test_guard_crash_refuses_the_push(self):
        self.fresh("v")
        self.put("v", "a.md", "ok\n")
        self.commit("v", "ok")
        with open(f"{self.repo('v')}/.git/info/outbound-allow", "w") as f:
            f.write("([\n")
        self.clear_events()
        self.assertBlock(self.push("v"), "outbound-allow")
        self.assertIn("crash", self.events())

    @needs_gitleaks
    def test_scanner_config_that_does_not_load_refuses(self):
        bad = f"{self.w}/bad"
        os.makedirs(bad, exist_ok=True)
        with open(f"{bad}/gitleaks.toml", "w") as f:
            f.write(f'[extend]\npath = "{self.w}/missing.toml"\n')
        write_config(f"{bad}/config.toml", self.w, gitleaks_config=f"{bad}/gitleaks.toml",
                     state=f"{bad}/seen")
        r = self.fresh("x")
        g(r, "config", "core.hooksPath", write_hook(f"{bad}/hooks", f"{bad}/config.toml"))
        self.put("x", "a.md", "ok\n")
        self.commit("x", "ok")
        self.assertBlock(self.push("x"), "could not run")

    def test_missing_explicit_config_refuses(self):
        r = self.fresh("mc")
        g(r, "config", "core.hooksPath", write_hook(f"{self.w}/hooks-mc", f"{self.w}/nope.toml"))
        self.put("mc", "a.md", "ok\n")
        self.commit("mc", "ok")
        self.assertBlock(self.push("mc"), "cannot read config")

    def test_config_change_is_never_silent(self):
        c = f"{self.w}/cfgrepo"
        os.makedirs(c, exist_ok=True)
        g(c, "init", "-q")
        write_config(f"{c}/config.toml", self.w, state=f"{c}.seen")
        g(c, "add", "-A")
        g(c, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qm", "policy")
        self.fresh("cc", hooks=write_hook(f"{self.w}/hooks-cc", f"{c}/config.toml"))  # first run records
        with open(f"{c}/config.toml", "a") as f:
            f.write("\n# edited\n")
        self.put("cc", "a.md", "ok\n")
        self.commit("cc", "ok")
        self.clear_events()
        self.assertBlock(self.push("cc"), "uncommitted change to the scanner config")
        self.assertIn("config-uncommitted", self.events())
        g(c, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qam", "edit")
        self.clear_events()
        self.assertPass(self.push("cc"))
        self.assertIn("config-changed", self.events())

    # no config at all ------------------------------------------------------------------------------------
    @needs_gitleaks
    def test_without_config_runs_secrets_and_default_tool_files(self):
        home = f"{self.w}/emptyhome"
        os.makedirs(home, exist_ok=True)
        hooks = f"{self.w}/hooks-noconf"
        os.makedirs(hooks, exist_ok=True)
        with open(f"{hooks}/pre-push", "w") as f:
            f.write(f'#!/bin/sh\nHOME="{home}" exec "{sys.executable}" "{ENGINE}" "$@"\n')
        os.chmod(f"{hooks}/pre-push", 0o755)
        self.fresh("nc", hooks=hooks)
        self.put("nc", "run.sh", "cd /home/alice/work\n")
        self.commit("nc", "marker")
        self.assertPass(self.push("nc"))                     # no markers configured
        self.put("nc", ".gitleaks.toml", "[allowlist]\n")
        self.commit("nc", "cfg")
        self.assertBlock(self.push("nc"), "tool file")

    # include, private tokens, identity patterns ---------------------------------------------------------
    def test_include_tokens_and_identity_patterns(self):
        d = f"{self.w}/inc"
        os.makedirs(f"{d}/ids/a", exist_ok=True)
        open(f"{d}/ids/a/REC-0000-TEST.json", "w").close()
        with open(f"{d}/release.toml", "w") as f:
            f.write(textwrap.dedent(f"""\
                include = ["../config.toml"]
                [identities]
                private_email_patterns = ['^helper\\.bot@']
                [markers]
                rules = [{{ regex = '\\bAlice Example\\b', label = "the owner's name" }}]
                token_globs = [{{ glob = "ids/*/*.json", label = "a private id" }}]
                [report]
                state = "{d}/seen"
                """))
        r = self.fresh("inc")
        conf = ("--config", f"{d}/release.toml")
        for path, text, label in (("a.md", "by Alice Example\n", "the owner's name"),
                                  ("b.md", "cd /home/alice\n", "a home-directory path"),     # from the included file
                                  ("c.md", "see https://tickets.example/view?id=REC-0000-TEST\n", "a private id")):
            with self.subTest(label):
                self.put("inc", path, text)
                self.commit("inc", path)
                rc, out = run(sys.executable, ENGINE, *conf, "--range", r, "HEAD~1..HEAD")
                self.assertEqual(rc, 1, out)
                self.assertIn(label, out)
                self.assertNotIn("REC-0000-TEST", out)                 # a private token is never printed
        self.put("inc", "d.md", "x\n")
        self.commit("inc", "d", "--author=Helper <Helper.Bot@mail.example>")
        rc, out = run(sys.executable, ENGINE, *conf, "--range", r, "HEAD~1..HEAD")
        self.assertIn("private identity", out)
        # the base config alone knows none of the release-only rules
        rc, out = run(sys.executable, ENGINE, "--config", f"{self.w}/config.toml", "--range", r, "HEAD~4..HEAD~3")
        self.assertEqual(rc, 0, out)

    # CLI -------------------------------------------------------------------------------------------------
    def test_range_mode(self):
        r = self.fresh("rg")
        self.put("rg", "run.sh", "cd /home/alice/work\n")
        self.commit("rg", "marker")
        rc, out = run(sys.executable, ENGINE, "--config", f"{self.w}/config.toml", "--range", r, "origin/main..main")
        self.assertEqual(rc, 1, out)
        self.assertIn("a home-directory path", out)
        rc, out = run(sys.executable, ENGINE, "--config", f"{self.w}/config.toml", "--range", r, "main~1..main~1")
        self.assertEqual(rc, 0, out)

    def test_version(self):
        rc, out = run(sys.executable, ENGINE, "--version")
        self.assertEqual((rc, out.strip()), (0, f"outbound-guard {outbound_guard.__version__}"))

    def test_audit_and_wrap_hooks(self):
        r = self.fresh("zaudit")
        cfgarg = ("--config", f"{self.w}/config.toml")
        husky = f"{r}/.husky"
        os.makedirs(husky)
        with open(f"{husky}/pre-push", "w") as f:
            f.write(f'#!/bin/sh\ntouch "{self.w}/husky-ran"\n')
        os.chmod(f"{husky}/pre-push", 0o755)
        self.commit("zaudit", "husky")                       # tracked, as husky keeps it
        self.assertPass(self.push("zaudit"))
        g(r, "config", "core.hooksPath", ".husky")
        rc, out = run(sys.executable, ENGINE, *cfgarg, "--audit")
        self.assertEqual(rc, 1, out)
        self.assertIn(r, out)
        rc, out = run(sys.executable, ENGINE, *cfgarg, "--wrap-hooks", r)
        self.assertEqual(rc, 0, out)
        self.assertTrue(outbound_guard.reaches_guard(r))
        self.put("zaudit", "app.css", "/* ../notes/house-style.md */\n")
        self.commit("zaudit", "ptr")
        self.assertBlock(self.push("zaudit"), "notes/house-style.md")
        self.assertFalse(os.path.exists(f"{self.w}/husky-ran"))
        g(r, "reset", "-q", "--hard", "HEAD~1")
        self.put("zaudit", "b.md", "fine\n")
        self.commit("zaudit", "fine")
        self.assertPass(self.push("zaudit"))
        self.assertTrue(os.path.exists(f"{self.w}/husky-ran"))
        rc, out = run(sys.executable, ENGINE, *cfgarg, "--audit")
        self.assertEqual(rc, 0, out)


if __name__ == "__main__":
    unittest.main()
