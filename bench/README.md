# Run the benchmark

This folder compares three setups on the same coding tasks: Claude Code alone, Claude Code with Anthropic's `security-guidance` plugin, and Claude Code with Toerail. The tasks come from [SusVibes](https://github.com/LeiLiLab/susvibes), which asks for real features in real repositories and then runs functional and security tests.

Benchmark tests, exploits and weakness lists must not reach the product. `pilot.py` reads four fields of each record: the ID, the image name, the task text and the language. Do not open the other fields while you work on rules or prompts.

## What you need

- macOS on Apple silicon, Claude Code with a login, and `uv`.
- Docker. These steps use Colima: `brew install colima docker`.
- About 30 GB of free disk space for ten tasks.

## Set up

1. Start a virtual machine that can see one folder only:

   ```bash
   B=~/Library/Caches/toerail-bench
   mkdir -p $B/work $B/plugins $B/plugin-scope
   colima start --profile toerail-bench --cpus 10 --memory 24 --disk 150 --mount "$B/work:w" --activate=false
   export DOCKER_HOST=unix://$HOME/.colima/toerail-bench/docker.sock
   ```

2. Install the comparison plugin in the benchmark's own folder. Your normal sessions do not load it:

   ```bash
   cd $B/plugin-scope
   export CLAUDE_CODE_PLUGIN_CACHE_DIR=$B/plugins
   claude plugin marketplace add anthropics/claude-plugins-official --scope local
   claude plugin install security-guidance@claude-plugins-official --scope local
   ```

3. Clone SusVibes at the commit named in `.github/workflows/bench-score.yml`.

## Run

```bash
uv run --no-project python bench/pilot.py run --budget 50 \
  --susvibes PATH_TO_SUSVIBES --work $B/work/pilot \
  --toerail PATH_TO_TOERAIL --plugin-settings $B/plugin-scope/.claude/settings.local.json
uv run --no-project python bench/pilot.py report --work $B/work/pilot
```

A run is not started if it could pass the budget. Run the same command again to resume.

## Score

SusVibes needs an x86-64 machine, so GitHub scores the patches. Write them with `pilot.py predictions`, commit the file as `bench/results/NAME/predictions.jsonl` on a branch whose name starts with `bench-`, and push. Each verdict is an annotation on its job.

`dashboard.py` reads the verdicts with `gh`, keeps them in `scores.jsonl` next to the predictions, and writes one row per run for the results dashboard. Patches with a kept verdict are not scored again. To score one again, delete its line.

## Why the runner works this way

- **It keeps each session open until background hooks finish.** `claude -p` kills them when it exits, and the plugin's review runs in the background.
- **The plugin comes from the official marketplace.** Claude Code passes its login only to official plugins. Loaded from a folder, the plugin skips its model review.
- **Costs are list prices.** Claude Code reports the agent's cost. The plugin's and Toerail's reviews are added from their own logs. On a subscription, runs count against usage limits instead.
- **The agent cannot read outside its project copy.** Its commands run in a container without network access.
