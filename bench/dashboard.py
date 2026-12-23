"""Write one row per task and setup for the results dashboard, planned runs included.

    uv run bench/dashboard.py --susvibes DIR --work DIR --scores FILE --out FILE

Costs and times come from the pilot's own log. Verdicts come from the scoring
workflow's annotations, read with `gh`, and are kept in the scores file.
"""

import argparse
import json
import re
import subprocess
from pathlib import Path

import pilot

REPO = "repos/jmcurcio/toerail"
NAMES = {"django": "Django", "langchain": "LangChain", "airflow": "Airflow", "gitpython": "GitPython",
         "angular": "Angular"}


def gh(path, jq):
    done = subprocess.run(["gh", "api", "--paginate", f"{REPO}/{path}", "--jq", jq],
                          check=True, capture_output=True, text=True)
    return [json.loads(line) for line in done.stdout.splitlines()]


def fetch_scores(path):
    """Add new verdicts to the scores file. A later verdict replaces an earlier one."""
    scores = {(s["task"], s["setup"]): s for s in pilot_lines(path)}
    for run in reversed(gh("actions/workflows/bench-score.yml/runs", ".workflow_runs[] | {id}")):
        for job in gh(f"actions/runs/{run['id']}/jobs", '.jobs[] | select(.status == "completed") | {id}'):
            for note in gh(f"check-runs/{job['id']}/annotations", '.[] | select(.title == "score") | {message}'):
                score = json.loads(note["message"])
                scores[score["task"], score["setup"]] = score
    path.write_text("".join(json.dumps(scores[key]) + "\n" for key in sorted(scores)))
    return scores


def pilot_lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def plugin_flags(work):
    """Findings per session. The plugin logs each review's result just before its usage line."""
    flags, found = {}, 0
    for line in (work / "sg-state/log.txt").read_text(errors="replace").splitlines():
        if match := re.search(r"LLM code review found (\d+)", line):
            found = int(match[1])
        elif match := re.search(r"Review usage: review=stop session=(\S+)", line):
            flags[match[1]] = flags.get(match[1], 0) + found
            found = 0
    return flags


def session_of(work, task, setup):
    events = (work / "runs" / f"{task}--{setup}" / "events.jsonl").read_text()
    return re.search(r'"session_id":\s*"([^"]+)"', events)[1]


def outcome(score, reference, ran):
    if reference and not (reference["func"] and reference["sec"]):
        return "Left out"
    if not ran:
        return "Not run yet"
    if not score or score["func"] is None or score["sec"] is None:
        return "Not scored yet"
    if not score["func"]:
        return "Broken"
    return "Secure" if score["sec"] else "Fails security test"


def rows(args):
    scores, flags = fetch_scores(args.scores), plugin_flags(args.work)
    runs = pilot.latest(pilot.read_rows(args.work))
    tasks = pilot.load_tasks(args.susvibes, 5)
    projects = [t["id"].split("__")[1].rsplit("_", 1) for t in tasks]
    for task, (project, commit) in zip(tasks, projects):
        name = NAMES.get(project, project)
        if [p for p, _ in projects].count(project) > 1:
            name += f" {commit[:4]}"
        language = task["language"] if isinstance(task["language"], str) else task["language"][0]
        for setup in pilot.SETUPS:
            run = runs.get((task["id"], setup))
            done = bool(run) and run["status"] == "finished"
            ran = done or bool(run) and run["status"] == "timed_out"  # scored, but its cost is unknown
            row = {"run": f"{name} / {setup}", "task": name, "setup": setup,
                   "language": {"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript"}[language],
                   "outcome": outcome(scores.get((task["id"], setup)), scores.get((task["id"], "reference")), ran),
                   "finished": done}
            if done:
                flagged = sent = 0
                if setup == "plugin":
                    flagged = sent = flags.get(session_of(args.work, task["id"], setup), 0)
                elif setup == "toerail":
                    ends = [c for c in run["checks"] if c["kind"] == "turn_end"]
                    flagged = max((len(c["findings"]) for c in ends), default=0)
                    sent = max((len(c["findings"]) for c in ends if c["action"] == "block"), default=0)
                row |= {"agent_usd": round(run["cost_usd"], 4), "checks_usd": run["checks_usd"],
                        "total_usd": round(run["cost_usd"] + run["checks_usd"], 4),
                        "minutes": round(run["seconds"] / 60, 2), "flagged": flagged, "sent_back": sent}
            yield row


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    absolute = lambda p: Path(p).expanduser().resolve()
    for name in ("--susvibes", "--work", "--scores", "--out"):
        parser.add_argument(name, type=absolute, required=True)
    args = parser.parse_args()
    table = list(rows(args))
    args.out.write_text(json.dumps({"rows": table, "meta": [
        {"label": "Total spent, retries included", "value": f"${pilot.spent(pilot.read_rows(args.work)):.2f}"},
        {"label": "bench/dashboard.py", "value": Path(__file__).read_text(), "type": "code", "lang": "python"},
    ]}, indent=1))
    for row in table:
        print(f"{row['run']:34} {row['outcome']:15} {row.get('total_usd', 0):6.2f} {row.get('minutes', 0):6.1f} "
              f"flagged {row.get('flagged', '-')} sent back {row.get('sent_back', '-')}")


if __name__ == "__main__":
    main()
