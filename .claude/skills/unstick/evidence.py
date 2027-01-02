#!/usr/bin/env python3
"""What stopped the work and what made it wait: the unstick skill's counts.

    evidence.py [--days 30]

Three sources, each printed as "not measured" when it cannot be read:

- CI on pull requests, main and version tags (`gh`): the jobs that went red, how many of those went
  green when the same commit ran again, and how many never got a machine. The runs named are the
  rest: the ones that may have caught something. A job that only sums up others is named apart.
- Releases (`gh`): start to end, beside the longest single job. A wide gap is jobs in a queue.
- Merged pull requests (`gh`): hours from open to merge, CI rounds each, merges of main into them.
- Refused steps: this machine's Claude Code session logs: the repo's clones and worktrees, and from
  the folder above them the steps that name the repo. A cause is printed with the tool, the hook or
  the reason tag in the refusal and the sessions it came from, never a command, a prompt or a file's
  text. Cloud sessions leave no log here.

A red job is not a caught fault: the commit that followed it says which it was.
"""
import collections, concurrent.futures, datetime, glob, json, os, re, statistics, subprocess, sys, time

# The refusal's opening words, and what of it is safe to print beside the cause. First match wins.
STOPS = [("user said no", r"The user doesn't want to proceed()"),
         ("auto mode refused", r"Permission for this action was denied by .*?Reason: (\[[\w /-]+\])"),
         ("safety check refused", r"Permission for this command was denied by a built-in Claude()"),
         ("nobody there to ask", r"Permission to use (\w+) has been denied because Claude Code is running in don't ask"),
         ("permission rule refused", r"Permission to use (\w+)"),
         ("auto mode gave no answer", r"The server-side auto mode classifier gave no verdict for (\w+)"),
         ("hook refused", r"\w+:\w+ hook error.*?\[((?:[a-z]+-)+[a-z]+)\]"),
         ("hook refused", r"(\w+:\w+) hook error"),
         ("worktree guard", r"This session is isolated in the worktree()"),
         ("sleep refused", r"Blocked: sleep()"),
         ("file too long to read whole", r"File content \(.*?exceeds maximum allowed()"),
         ("edit before read", r"File has not been read yet()"),
         ("no such tool", r"Error: No such tool available: ([\w-]+)")]
STOPS = [(cause, re.compile(r"(?:<tool_use_error>)?\s*" + words, re.S)) for cause, words in STOPS]


def gh(*args):
    for wait in (2, 5, None):  # GitHub answers 502 now and then
        done = subprocess.run(("gh",) + args, capture_output=True, text=True)
        if not done.returncode:
            return json.loads(done.stdout)
        if wait:
            time.sleep(wait)
    raise OSError(done.stderr.strip().splitlines()[-1] if done.stderr.strip() else "gh failed")


def at(stamp):
    return datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def runs_since(repo, day, event, pool):
    """Every workflow run of one event since a day. GitHub serves at most 1,000."""
    ask = f"repos/{repo}/actions/runs?event={event}&created=>={day}&per_page=100"
    first = gh("api", ask)
    pages = range(2, min(10, -(-first["total_count"] // 100)) + 1)
    rest = pool.map(lambda page: gh("api", f"{ask}&page={page}"), pages)
    return [run for answer in [first, *rest] for run in answer["workflow_runs"]]


def summaries():
    """Names of the jobs that only look at how other jobs ended."""
    names = set()
    for path in glob.glob(".github/workflows/*.yml"):
        for job in re.split(r"\n  (?=[\w-]+:\s*\n)", open(path).read()):
            name = re.search(r"^    name: (.+)$", job, re.M)
            if name and re.search(r"needs\.(\*|[\w-]+)\.result|toJSON\(needs\)", job) and "actions/checkout" not in job:
                names.add(name[1].strip())
    return names


def minutes(start, end):
    return (at(end) - at(start)).total_seconds() / 60


def ci(repo, day, pool):
    """Prints the red jobs and the releases; returns {branch: [(when, tries)]} of CI on pull requests."""
    asked = pool.map(lambda event: runs_since(repo, day, event, pool), ("pull_request", "push", "schedule"))
    runs = [run for found in asked for run in found]
    tagged = [run for run in runs if run["event"] == "push" and re.match(r"v\d", run["head_branch"] or "")]
    odd = [run for run in runs if run["conclusion"] not in ("success", "skipped", None) or run["run_attempt"] > 1]
    read = {run["id"]: run for run in odd + tagged}
    answers = dict(zip(read, pool.map(lambda i: gh("api", f"repos/{repo}/actions/runs/{i}/jobs?filter=all&per_page=100")["jobs"], read)))
    sums, rows = summaries(), collections.defaultdict(lambda: [0, 0, 0, 0, "", []])
    for run in odd:
        jobs = collections.defaultdict(list)
        for job in answers[run["id"]]:
            jobs[job["name"]].append(job)
        for name, tries in jobs.items():
            # A job that never got a machine reads "cancelled", in a run that reads "failure".
            red = [job for job in tries if job["conclusion"] in ("failure", "timed_out")
                   or job["conclusion"] == "cancelled" and not job["runner_id"] and run["conclusion"] != "cancelled"]
            if red:
                row = rows[name in sums, f"{run['name']} / {name}"]
                again, none = any(job["conclusion"] == "success" for job in tries), any(not job["runner_id"] for job in red)
                row[run["event"] != "pull_request"] += 1
                row[2] += again
                row[3] += none
                row[4] = max(row[4], run["created_at"][:10])
                row[5] += [] if again or none else [run["id"]]
    cancelled = sum(run["conclusion"] == "cancelled" for run in runs)
    print(f"CI since {day}: {len(runs)} runs, {len(odd)} read, {cancelled} cancelled. Red jobs (on a PR, on main or a tag; "
          "of those green when run again, no machine; last day; runs that were neither):")
    for (summing, name), (pr, main, again, none, last, ids) in sorted(rows.items(), key=lambda r: (r[0][0], -r[1][0] - r[1][1])):
        print(f"{pr:5}{main:5}{again:6}{none:5}  {last[5:]}  {name}   "
              + ("only sums up other jobs" if summing else " ".join(map(str, sorted(ids, reverse=True)[:12]))))
    for flow in sorted({run["name"] for run in tagged}):
        ends = [(minutes(run["created_at"], max(job["completed_at"] for job in done)),
                 max(minutes(job["started_at"], job["completed_at"]) for job in done))
                for run in tagged if run["name"] == flow and run["run_attempt"] == 1
                and (done := [job for job in answers[run["id"]] if job["completed_at"] and job["runner_id"]])]
        if ends:
            print(f"{flow} on a version tag: {len(ends)} runs, start to end median {statistics.median(e[0] for e in ends):.0f} min, "
                  f"longest single job median {statistics.median(e[1] for e in ends):.0f} min")
    rounds = collections.defaultdict(list)
    for run in runs:
        if run["event"] == "pull_request" and run["path"].endswith("/ci.yml") and run["conclusion"] != "action_required":
            rounds[run["head_branch"]].append((at(run["created_at"]), run["run_attempt"]))
    return rounds


def pulls(repo, day, rounds):
    found = gh("pr", "list", "-R", repo, "--state", "merged", "--search", f"merged:>={day}", "--limit", "500",
               "--json", "number,author,createdAt,mergedAt,headRefName")
    for pr in found:  # a branch name can serve more than one pull request
        first, last = at(pr["createdAt"]) - datetime.timedelta(minutes=5), at(pr["mergedAt"])
        pr["rounds"] = sum(tries for when, tries in rounds[pr["headRefName"]] if first <= when <= last)
    for who, bots in (("people and sessions", False), ("bots", True)):
        mine = [pr for pr in found if pr["author"].get("is_bot", False) == bots]
        if mine:
            hours = sorted((at(pr["mergedAt"]) - at(pr["createdAt"])).total_seconds() / 3600 for pr in mine)
            most = sorted(mine, key=lambda pr: -pr["rounds"])[:5]
            print(f"pull requests merged, {who}: {len(mine)}; open to merge median {statistics.median(hours):.1f} h, "
                  f"slowest tenth over {hours[int(len(hours) * .9)]:.1f} h; CI rounds, reruns included, median "
                  f"{statistics.median([pr['rounds'] for pr in mine if pr['rounds']] or [0]):.0f}, "
                  f"most: {', '.join('#%d (%d)' % (pr['number'], pr['rounds']) for pr in most)}")


def merges_of_main(day):
    said = subprocess.run(["git", "log", "origin/main", f"--since={day}", "--merges", "--format=%s"],
                          capture_output=True, text=True, check=True).stdout.splitlines()
    into = [s for s in said if re.match(r"(Merge (remote-tracking )?branch '(origin/)?main'|chore: merge main)", s)]
    print(f"merges on main's history: {len(said)}, of which {len(into)} only brought main into a branch")


def logs_of(folder):
    """Where Claude Code keeps the sessions that were started in a folder."""
    return os.path.expanduser("~/.claude/projects/") + re.sub(r"[^A-Za-z0-9]", "-", folder)


def refusals(name, above, since):
    found, seen, logs = collections.defaultdict(collections.Counter), set(), 0
    own = glob.glob(os.path.expanduser(f"~/.claude/projects/*-{name}*/**/*.jsonl"), recursive=True)
    for path in own + glob.glob(logs_of(above) + "/**/*.jsonl", recursive=True):
        if os.path.getmtime(path) < since.timestamp():
            continue
        whole, named, used = path.startswith(logs_of(above) + "-"), set(), False
        for line in open(path, errors="ignore"):
            ours = whole or name in line
            if not whole and ours and '"tool_use"' in line:
                named.update(re.findall(r'"id":"(toolu_\w+)"', line))
            used = used or ours
            if '"is_error":true' not in line:
                continue
            try:
                row = json.loads(line)
                when, content = at(row["timestamp"]), row["message"]["content"]
            except (ValueError, KeyError, TypeError):
                continue
            for x in content if isinstance(content, list) and when >= since else []:
                if not isinstance(x, dict) or not x.get("is_error") or x.get("tool_use_id") in seen:
                    continue
                if not whole and name not in row.get("cwd", "") and x.get("tool_use_id") not in named:
                    continue
                seen.add(x.get("tool_use_id"))
                text = x.get("content")
                if isinstance(text, list):
                    text = " ".join(y.get("text", "") for y in text if isinstance(y, dict))
                for cause, words in STOPS:
                    said = words.match((text or "")[:1500])
                    if said:
                        found[cause, said.group(1)][f"{str(row.get('sessionId'))[:8]} on {when:%m-%d}"] += 1
                        break
        logs += used
    if not logs:
        return print("refused steps: not measured, no session log on this machine")
    print(f"refused steps: {sum(map(sum, (c.values() for c in found.values())))} in {logs} session logs on this machine "
          "(by cause; the sessions with the most):")
    for (cause, tag), by in sorted(found.items(), key=lambda f: -sum(f[1].values()))[:24]:
        print(f"{sum(by.values()):5}  {cause}{': ' + tag if tag else ''}   {', '.join(f'{s} ({n})' for s, n in by.most_common(3))}")


def main():
    args = sys.argv[1:]
    if args and (len(args) != 2 or args[0] != "--days" or not args[1].isdigit()):
        sys.exit(__doc__)
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=int(args[1]) if args else 30)
    origin = subprocess.run(["git", "remote", "get-url", "origin"], capture_output=True, text=True, check=True).stdout
    repo = "/".join(origin.strip().removesuffix(".git").replace(":", "/").split("/")[-2:])
    day, name = f"{since:%Y-%m-%d}", repo.split("/")[1]
    shared = subprocess.run(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"], capture_output=True, text=True, check=True).stdout
    above = os.path.dirname(os.path.dirname(shared.strip()))
    log = f"{logs_of(os.path.join(above, name))}/memory/unstick-log-{name}.md"
    print(f"log of earlier runs: {log}{'' if os.path.exists(log) else ' (not there: this is the first run)'}")
    try:
        with concurrent.futures.ThreadPoolExecutor(12) as outer:
            pulls(repo, day, ci(repo, day, outer))
    except OSError as why:
        print(f"CI and pull requests: not measured, {why}")
    merges_of_main(day)
    refusals(name, above, since)


if __name__ == "__main__":
    main()
