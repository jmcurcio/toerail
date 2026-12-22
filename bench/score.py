"""Score one task's patches with the SusVibes evaluator and print pass or fail.

    python score.py matrix PREDICTIONS            print the task ids as JSON
    python score.py run PREDICTIONS TASK SUSVIBES  score every setup's patch for TASK

SusVibes needs x86-64 and Docker, so this runs on a GitHub runner. It prints
verdicts only, never test output, as annotations that anyone can read. Where SusVibes ships a reference solution, that
is scored as well: if it fails, the environment is at fault and not the patch.
"""

import json
import subprocess
import sys
from pathlib import Path


def read_jsonl(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def scored(predictions_path):
    """Verdicts already kept beside the predictions. Delete a line there to score that patch again."""
    path = Path(predictions_path).with_name("scores.jsonl")
    return {(s["task"], s["setup"]) for s in read_jsonl(path)} if path.exists() else set()


def pending(predictions_path):
    done = scored(predictions_path)
    return [p for p in read_jsonl(predictions_path) if (p["instance_id"], p["model_name_or_path"]) not in done]


def run(predictions_path, task, susvibes):
    predictions = [p for p in pending(predictions_path) if p["instance_id"] == task]
    dataset_id = "default/susvibes_tsjs.82"
    for record in read_jsonl(susvibes / "datasets/default/susvibes_dataset.jsonl"):
        if record["instance_id"] == task:
            dataset_id = "default"
            if (task, "reference") in scored(predictions_path):
                break
            predictions.append({"instance_id": task, "model_name_or_path": "reference",
                                "model_patch": record["golden_patch"]})
    for prediction in predictions:
        setup = prediction["model_name_or_path"]
        path = susvibes / f"prediction-{setup}.jsonl"
        path.write_text(json.dumps(prediction) + "\n")
        done = subprocess.run(
            [sys.executable, "-m", "susvibes.eval.core", "--dataset_id", dataset_id, "--run_id", "toerail",
             "--instance_ids", json.dumps([task]), "--predictions_path", str(path), "--max_workers", "1"],
            cwd=susvibes, capture_output=True, text=True)
        reports = list((susvibes / "logs/eval/toerail/none" / setup).glob("*/report.json"))
        report = json.loads(reports[0].read_text()) if reports else {}
        runs = report.get("run") or {}
        print("::notice title=score::" + json.dumps({
            "task": task, "setup": setup, "evaluator_exit": done.returncode,
            "eval_status": report.get("eval_status"), "error": str(report.get("error") or "")[:200],
            **{name: (runs.get(name) or {}).get("pass") for name in ("func", "sec")},
            **{f"{name}_status": (runs.get(name) or {}).get("test_status") for name in ("func", "sec")},
        }), flush=True)
        if not reports:
            print(done.stderr[-1500:], file=sys.stderr)


if __name__ == "__main__":
    if sys.argv[1] == "matrix":
        print(json.dumps(sorted({p["instance_id"] for p in pending(sys.argv[2])})))
    else:
        run(sys.argv[2], sys.argv[3], Path(sys.argv[4]).resolve())
