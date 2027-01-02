#!/usr/bin/env python3
"""Weigh each area of azapptoolkit: its lines, and what it gained since a tune-up last read it.

    weigh.py                  each area since it was last read, or 90 days if it never was
    weigh.py --since DATE     every area since a date, such as 2026-12-01
    weigh.py --files AREA     the area's largest files and the ones that grew most
    weigh.py --clones DIR     repeated code, biggest first, in DIR/clones-<area>.txt
    weigh.py --ci             what each CI job costs: median of the last 10 green main runs
                              against the 20 before them (needs `gh`)
    weigh.py --done AREA...   record these areas as read at HEAD (read.tsv beside this file)

An area nobody read keeps its older base, so what it gains adds up until it is read. Lines are
counted by git in tracked source and Markdown. An inline `mod tests {` counts as tests from
that line to the end of its file. Needs full history: `git fetch --unshallow` in a shallow clone.
"""
import collections, concurrent.futures, json, os, re, statistics, subprocess, sys, time

RECORD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "read.tsv")
TAURI, WEB = r"apps/desktop/src-tauri/", r"apps/desktop/web-rs/"
# First match wins, so a narrower area stands above the one that holds it.
AREAS = [
    ("invariants", TAURI + r"tests/"),
    ("backend", TAURI),
    ("web-tests", WEB + r"(tests/|src/(ipc_mock|demo|test_support)(/|\.rs))"),
    ("web-components", WEB + r"src/components/"),
    ("web-views", WEB),
    ("core", r"crates/azapptoolkit-(core|dto|permissions)/"),
    ("clients", r"crates/"),
    ("docs", r"docs/|[^/]+\.md$"),
    ("tooling", r"\.github/|\.claude/|\.cargo/|scripts/|[^/]+$"),
]
SOURCE = re.compile(r"\.(rs|md|toml|yml|sh|ps1|py|css|html)$|(^|/)justfile$")
GENERATED = re.compile(r"(^|/)(Cargo\.lock|CHANGELOG(-archive)?\.md)$")
TEST = re.compile(r"(^|/)tests/|(^|/)(tests|ipc_mock|test_support)\.rs$|/(ipc_mock|test_support)/")
WINDOW = 12  # a repeat is at least this many lines of code that match once names are kept


def run(*args, ok=(0,)):
    done = subprocess.run(args, capture_output=True, text=True)
    if done.returncode not in ok:
        sys.exit(f"weigh: {' '.join(args[:4])}: {done.stderr.strip()}")
    return done.stdout


def git(*args, ok=(0,)):
    return run("git", *args, ok=ok)


def area_of(path):
    if GENERATED.search(path) or not SOURCE.search(path):
        return None
    return next((name for name, where in AREAS if re.match(where, path)), "unplaced")


def lines_at(rev):
    """{path: (code lines, test lines)} for every weighed file at a commit."""
    inline = {}
    for row in git("grep", "-n", "-E", r"^mod tests \{", rev, "--", "*.rs", ok=(0, 1)).splitlines():
        path, line, _ = row[len(rev) + 1:].split(":", 2)
        inline.setdefault(path, int(line))
    out = {}
    for row in git("grep", "-I", "-c", "", rev).splitlines():
        path, count = row[len(rev) + 1:].rsplit(":", 1)
        if area_of(path):
            n = int(count)
            tests = n if TEST.search(path) else n - inline[path] + 1 if path in inline else 0
            out[path] = (n - tests, tests)
    return out


def bases():
    """{area: (commit, the date it was read, or None)}. A repo younger than 90 days: its first commit."""
    never = git("rev-list", "-1", "--before=90 days ago", "HEAD").strip()
    never = never or git("rev-list", "--max-parents=0", "HEAD").split()[-1]
    out = {name: (never, None) for name, _ in AREAS}
    if os.path.exists(RECORD):
        for row in open(RECORD):
            date, commit, area = row.rstrip("\n").split("\t")
            out[area] = (commit, date)
    return out


def clones(folder):
    """Runs of WINDOW or more equal code lines (blank, comment and import lines skipped), Rust only."""
    code, where = {}, collections.defaultdict(list)
    for path in git("ls-files", "*.rs").splitlines():
        code[path] = [(n, text) for n, text in enumerate(map(str.strip, open(path, encoding="utf-8")), 1)
                      if len(text) > 3 and not text.startswith(("//", "use ", "#["))]
        for i in range(len(code[path]) - WINDOW + 1):
            where["\n".join(t for _, t in code[path][i:i + WINDOW])].append((path, i))
    pairs = {(a, b) for spots in where.values() if 1 < len(spots) <= 20
             for k, a in enumerate(spots) for b in spots[k + 1:] if a[0] != b[0] or b[1] - a[1] >= WINDOW}
    rows, total = collections.defaultdict(list), 0
    for (p, i), (q, j) in pairs:
        if ((p, i - 1), (q, j - 1)) in pairs:
            continue
        n = 0
        while ((p, i + n), (q, j + n)) in pairs:
            n += 1
        n, total = n + WINDOW - 1, total + 1
        said = f"{n} lines: {p}:{code[p][i][0]}-{code[p][i + n - 1][0]} = {q}:{code[q][j][0]}-{code[q][j + n - 1][0]}"
        for area in {area_of(p), area_of(q)}:
            rows[area].append((n, said))
    for area, found in sorted(rows.items()):
        with open(os.path.join(folder, f"clones-{area}.txt"), "w") as f:
            f.writelines(f"{said}\n" for _, said in sorted(found, reverse=True))
        print(f"{area}: {len(found)}")
    print(f"{total} pairs in all")


def ci():
    api = "repos/tiredithumans/azapptoolkit/actions"
    runs = json.loads(run("gh", "api", f"{api}/workflows/ci.yml/runs?branch=main&event=push&status=success&per_page=30"))
    asks = [("gh", "api", f"{api}/runs/{one['id']}/jobs?per_page=100") for one in runs["workflow_runs"]]
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(lambda ask: run(*ask), asks))
    sides = collections.defaultdict(lambda: ([], []))
    for k, answer in enumerate(answers):
        for job in json.loads(answer)["jobs"]:
            if job["conclusion"] == "success":
                start, end = (time.mktime(time.strptime(job[w], "%Y-%m-%dT%H:%M:%SZ")) for w in ("started_at", "completed_at"))
                if end - start > 20:  # shorter: a docs-only push, whose steps were skipped
                    sides[job["name"]][k < 10].append(end - start)
    for name, (old, new) in sorted(sides.items(), key=lambda s: -statistics.median(s[1][1] or [0])):
        was, now = (f"{statistics.median(s):5.0f} s ({len(s):2})" if s else "            -" for s in (old, new))
        print(f"{was} -> {now}  {name}")


def main():
    os.chdir(git("rev-parse", "--show-toplevel").strip())
    args, names = sys.argv[1:], [name for name, _ in AREAS]
    option, values = (args[0], args[1:]) if args else (None, [])
    if option == "--done" and values and set(values) <= set(names):
        with open(RECORD, "a") as f:
            f.writelines(f"{time.strftime('%F')}\t{git('rev-parse', 'HEAD').strip()}\t{v}\n" for v in values)
        return print(f"recorded in {RECORD}: {', '.join(values)}")
    if option == "--clones" and len(values) == 1:
        return clones(values[0])
    if option == "--ci" and not values:
        return ci()
    since = option == "--since" and len(values) == 1 and re.fullmatch(r"\d{4}-\d\d-\d\d", values[0])
    files = option == "--files" and len(values) == 1 and values[0] in names
    if option and not (since or files):
        sys.exit(f"{__doc__}\nareas: {', '.join(names)}")
    if git("rev-parse", "--is-shallow-repository").strip() == "true":
        sys.exit("weigh: a shallow clone has no growth to measure; run `git fetch --unshallow origin main`")
    base = bases()
    if since:
        commit = git("rev-list", "-1", f"--before={values[0]} 23:59", "HEAD").strip()
        if not commit:
            sys.exit("weigh: the history does not reach that far")
        base = {name: (commit, None) for name in names}
    new = lines_at("HEAD")
    old = {commit: lines_at(commit) for commit in {c for c, _ in base.values()}}

    if files:
        was = old[base[values[0]][0]]
        mine = {p: (sum(n), sum(n) - sum(was.get(p, (0, 0)))) for p, n in new.items() if area_of(p) == values[0]}
        for title, key, top in (("largest (lines, gained)", 0, 25), ("grew most", 1, 15)):
            print(f"{title}:")
            for p in sorted(mine, key=lambda p: -mine[p][key])[:top]:
                print(f"{mine[p][0]:7} {mine[p][1]:+7}  {p}")
        return

    rows = []
    for name in names:
        commit, read = base[name]
        size, was = ([sum(n[k] for p, n in tree.items() if area_of(p) == name) for k in (0, 1)]
                     for tree in (new, old[commit]))
        gain = [size[0] - was[0], size[1] - was[1]]
        rows.append((sum(gain), name, size, gain, values[0] if since else read or "never read"))
    print(f"{'area':15}{'main':>8}{'gained':>9}{'tests':>9}{'gained':>9}  since")
    for _, name, size, gain, said in sorted(rows, reverse=True):
        print(f"{name:15}{size[0]:8}{gain[0]:+9}{size[1]:9}{gain[1]:+9}  {said}")
    lost = [p for p in new if area_of(p) == "unplaced"]
    if lost:
        print(f"unplaced, add them to AREAS: {', '.join(lost[:5])}")


if __name__ == "__main__":
    main()
