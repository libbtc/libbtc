#!/usr/bin/env python3
# Copyright (c) 2026 libbtc developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Merges a pull request of libbtc/libbtc into master, for maintainers.

Usage: merge_pr.py <number>

Shows the commits, the changed files and the result of CI. Then it asks before it
creates the merge commit, and again before it pushes. In between, the merge can be
built and tested in another terminal.

It works on the local master, which must not have other changes or commits. The
remote is the one with the URL of libbtc/libbtc, whatever its name is. The merge
commit is signed if commit.gpgsign is set.
"""

import argparse, json, re, subprocess, sys, urllib.request

REPOSITORY = "libbtc/libbtc"
BRANCH = "master"


def git(*args):
    """returns the output, and stops the script after an error"""
    result = subprocess.run(["git", *args], stdout=subprocess.PIPE, universal_newlines=True)
    if result.returncode != 0:
        sys.exit("ERROR: git %s failed" % args[0])
    return result.stdout.strip()


def show(*args):
    subprocess.run(["git", "--no-pager", *args], check=True)


def api(path):
    request = urllib.request.Request("https://api.github.com/repos/%s/%s" % (REPOSITORY, path),
                                     headers={"Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except OSError as error:
        sys.exit("ERROR: GitHub: %s" % error)


def find_remote():
    for line in git("remote", "-v").splitlines():
        name, url, kind = line.split()[:3]
        if kind == "(push)" and re.search(r"[:/]%s(\.git)?/?$" % re.escape(REPOSITORY), url):
            return name
    sys.exit("ERROR: no remote for %s. Add it with: git remote add upstream git@github.com:%s.git" % (REPOSITORY, REPOSITORY))


def ci_result(commit):
    """returns a text, and whether everything has passed"""
    runs = api("commits/%s/check-runs?per_page=100" % commit)["check_runs"]
    if not runs:
        return "hasn't run. Maybe the workflows have to be approved on GitHub", False
    running = [run["name"] for run in runs if run["status"] != "completed"]
    failed = [run["name"] for run in runs
              if run["status"] == "completed" and run["conclusion"] not in ("success", "skipped", "neutral")]
    if failed:
        return "FAILED: " + ", ".join(failed), False
    if running:
        return "still running: " + ", ".join(running), False
    return "all %d checks have passed" % len(runs), True


def confirm(question):
    try:
        return input(question + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        print()
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("number", type=int, help="the number of the pull request")
    number = parser.parse_args().number
    sys.stdout.reconfigure(line_buffering=True) # the output of git comes in between

    remote = find_remote()
    if git("rev-parse", "--abbrev-ref", "HEAD") != BRANCH:
        sys.exit("ERROR: not on %s. Run: git checkout %s" % (BRANCH, BRANCH))
    if git("status", "--porcelain", "--untracked-files=no"):
        sys.exit("ERROR: there are changes that aren't committed")

    pull = api("pulls/%d" % number)
    if pull["state"] != "open":
        sys.exit("ERROR: #%d is already %s" % (number, "merged" if pull["merged"] else "closed"))
    if pull["base"]["ref"] != BRANCH:
        sys.exit("ERROR: #%d is for the branch %s" % (number, pull["base"]["ref"]))
    if pull["draft"]:
        sys.exit("ERROR: #%d is a draft" % number)

    # exactly this commit is shown, checked and merged, even if somebody pushes another one in the meantime
    commit = pull["head"]["sha"]
    git("fetch", "--quiet", remote, BRANCH, "refs/pull/%d/head" % number)
    if subprocess.run(["git", "cat-file", "-e", commit + "^{commit}"], stderr=subprocess.DEVNULL).returncode != 0:
        sys.exit("ERROR: the pull request has just changed, try again")

    upstream = "%s/%s" % (remote, BRANCH)
    git("merge", "--quiet", "--ff-only", upstream)
    before = git("rev-parse", "HEAD")
    if before != git("rev-parse", upstream):
        sys.exit("ERROR: the local %s has commits that aren't in %s, they would be pushed too" % (BRANCH, upstream))

    title = "".join(c for c in pull["title"] if c.isprintable()).strip()
    ci, passed = ci_result(commit)
    print("#%d by %s: %s\n%s/files\n" % (number, pull["user"]["login"], title, pull["html_url"]))
    show("log", "--reverse", "--format=%h %an: %s", "%s..%s" % (before, commit))
    print()
    show("diff", "--stat", "%s...%s" % (before, commit))
    print("\nCommit: %s\nCI:     %s\n" % (commit, ci))

    if not confirm("Merge it into the local %s%s?" % (BRANCH, "" if passed else ", although CI hasn't passed")):
        sys.exit("Nothing was merged")
    message = "Merge pull request #%d: %s" % (number, title)
    if subprocess.run(["git", "merge", "--no-ff", "--quiet", "-m", message, commit]).returncode != 0:
        subprocess.run(["git", "merge", "--abort"], stderr=subprocess.DEVNULL)
        sys.exit("ERROR: the merge has failed, nothing was changed. After a conflict, the author has to rebase")

    print()
    show("log", "-1", "--format=%h %s")
    if not confirm("Push it to %s?" % REPOSITORY):
        sys.exit("Not pushed. To push it later: git push %s %s\nTo undo the merge:   git reset --keep %s"
                 % (remote, BRANCH, before[:12]))
    if subprocess.run(["git", "push", remote, BRANCH]).returncode != 0:
        sys.exit("ERROR: not pushed. Undo the merge with: git reset --keep %s" % before[:12])


if __name__ == "__main__":
    main()
