"""Rule evidence, optional LLM proposals, and honest independent annotation scoring."""
import json
import re
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import cohen_kappa_score, precision_recall_fscore_support

RULES = json.loads(Path(__file__).with_name("mitre_rules.json").read_text(encoding="utf-8"))
IDS = [r["id"] for r in RULES]


def classify(row, llm=None):
    evidence, uncovered, proposals = [], [], []
    for rule in RULES:
        if rule.get("event") and float(row.get(rule["event"], 0)) >= rule["threshold"]:
            evidence.append({"technique": rule["id"], "source": "rule:event", "evidence": rule["event"]})
    for command in json.loads(row["commands"]):
        matched = [rule["id"] for rule in RULES if rule["pattern"] and re.search(rule["pattern"], command, re.I)]
        evidence.extend({"technique": technique, "source": "rule:command", "evidence": command} for technique in matched)
        if not matched:
            uncovered.append(command)
            if llm is not None:
                answer = llm.ask(command, task="mitre", allowed=IDS)
                try:
                    candidates = json.loads(answer["text"])
                    if isinstance(candidates, list):
                        proposals.extend({"technique": t, "source": answer["source"], "evidence": command}
                                         for t in candidates if isinstance(t, str) and t in IDS)
                except (ValueError, TypeError):
                    continue
    return {"techniques": sorted({e["technique"] for e in evidence}), "evidence": evidence,
            "uncovered": uncovered, "llm_proposals": proposals}


def annotate(frame, output, llm=None):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    records = [{"session_id": row["session_id"], **classify(row, llm)} for row in frame.to_dict("records")]
    (output / "mitre.json").write_text(json.dumps(records, ensure_ascii=False, indent=2), encoding="utf-8")
    sample = frame.sample(min(100, len(frame)), random_state=42)[["session_id", "commands", "attempts", "failed_logins", "success"]].copy()
    sample["techniques"] = ""
    sample["reviewed"] = ""
    # Never overwrite student work on repeated pipeline runs.
    for student in ("a", "b"):
        target = output / f"annotation_student_{student}.csv"
        if not target.exists():
            sample.to_csv(target, index=False)
    return records


def score_annotations(a, b, records):
    """Evaluate on reviewed rows only; a blank technique set is valid only with reviewed=1."""
    for frame in (a, b):
        if not {"session_id", "techniques", "reviewed"}.issubset(frame.columns):
            raise ValueError("Required columns: session_id, techniques, reviewed")
        if frame.session_id.duplicated().any():
            raise ValueError("Duplicate session_id in annotation")
    a = a[a.reviewed.astype(str).isin(["1", "1.0", "true", "True"])].copy()
    b = b[b.reviewed.astype(str).isin(["1", "1.0", "true", "True"])].copy()
    joined = a[["session_id", "techniques"]].merge(b[["session_id", "techniques"]], on="session_id", suffixes=("_a", "_b"))
    predicted = {r["session_id"]: set(r["techniques"]) for r in records}
    if joined.empty:
        raise ValueError("No sessions reviewed by both students")
    if not set(joined.session_id).issubset(predicted):
        raise ValueError("Annotation contains sessions outside the current dataset")

    def matrix(values):
        rows = []
        for value in values:
            techniques = set(re.split(r"[;,\s]+", str(value).strip())) - {"", "nan"}
            if not techniques.issubset(IDS):
                raise ValueError("Unknown ATT&CK IDs: " + ", ".join(sorted(techniques - set(IDS))))
            rows.append([int(t in techniques) for t in IDS])
        return np.asarray(rows)

    ya, yb = matrix(joined.techniques_a.fillna("")), matrix(joined.techniques_b.fillna(""))
    yp = np.asarray([[int(t in predicted[sid]) for t in IDS] for sid in joined.session_id])
    result = {"sessions": len(joined), "reference": "separate independent raters; no fabricated consensus"}
    for name, truth in (("student_a", ya), ("student_b", yb)):
        p, r, f, _ = precision_recall_fscore_support(truth, yp, average="micro", zero_division=0)
        result[name] = {"precision": float(p), "recall": float(r), "f1": float(f)}
    # Kappa on session x technique binary decisions, not on arbitrary label strings.
    kappa = cohen_kappa_score(ya.ravel(), yb.ravel()) if len(np.unique(np.concatenate([ya.ravel(), yb.ravel()]))) > 1 else float("nan")
    result["cohen_kappa"] = float(kappa) if np.isfinite(kappa) else None
    return result
