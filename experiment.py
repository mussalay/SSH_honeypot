"""Randomized synthetic A/B experiment with one independent session per agent."""
import json
import random
from pathlib import Path

import pandas as pd
from scipy.stats import mannwhitneyu

from terminal import VirtualTerminal


def run_experiment(output="results", agents=400, seed=117):
    rng = random.Random(seed)
    groups = ["A"] * (agents // 2) + ["B"] * (agents - agents // 2)
    rng.shuffle(groups)
    rows = []
    for i, group in enumerate(groups):
        # Policy and patience are drawn identically and do not depend on assignment.
        policy_rng = random.Random(seed * 10000 + i)
        script = policy_rng.choices(["whoami", "ls", "uname -a", "pwd", "id", "uptime", "ps aux", "date", "unknown_probe"],
                                    k=policy_rng.randint(5, 18))
        patience = policy_rng.randint(1, 4)
        terminal, failures, duration, executed, aborted = VirtualTerminal(), 0, 0., 0, False
        for command in script:
            response = terminal.execute(command, "Standard" if group == "A" else "LLM Mode")
            executed += 1
            duration += policy_rng.uniform(2, 15) + len(response["text"]) / policy_rng.uniform(20, 80)
            failures += int("command not found" in response["text"])
            if failures >= patience:
                aborted = True
                break
        rows.append({"agent_id": f"agent-{i:04}", "group": group, "day": i % 7 + 1,
                     "duration": round(duration, 3), "commands": executed, "aborted": int(aborted)})
    frame = pd.DataFrame(rows)
    stats = []
    for metric in ("duration", "commands", "aborted"):
        a, b = (frame.loc[frame.group == group, metric] for group in ("A", "B"))
        u, p = mannwhitneyu(a, b, alternative="two-sided")
        stats.append({"metric": metric, "median_A": float(a.median()), "median_B": float(b.median()),
                      "mean_A": float(a.mean()), "mean_B": float(b.mean()), "U": float(u), "p_value": float(p)})
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    frame.to_csv(output / "ab_sessions.csv", index=False)
    (output / "ab_stats.json").write_text(json.dumps({"synthetic": True, "seed": seed, "days": 7,
        "llm_mode": "Mock", "note": "Synthetic agent policy; does not establish effectiveness against real attackers. Three exploratory tests, unadjusted p-values.",
        "statistics": stats}, indent=2), encoding="utf-8")
    return frame
