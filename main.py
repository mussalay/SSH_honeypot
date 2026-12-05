"""Generate, process, train once, persist. Run before starting the dashboard."""
import argparse
import hashlib
import json
from pathlib import Path

from database import save_sessions
from experiment import run_experiment
from generator import generate, prepare_basemap
from mitre import annotate
from preprocessing import parse_logs

ROOT = Path(__file__).resolve().parent


def run(count=1000, seed=42, data_dir="data", results_dir="results", force=False, llm_mitre=False):
    data, results = ROOT / data_dir, ROOT / results_dir
    data.mkdir(parents=True, exist_ok=True)
    results.mkdir(parents=True, exist_ok=True)
    prepare_basemap(data / "world_map.json")
    manifest_path = results / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}
    source = data / "cowrie.json"
    if not source.exists() or manifest.get("count") != count or manifest.get("seed") != seed:
        print(f"Generating {count} fictional sessions", flush=True)
        generate(source, count, seed)
    signature = hashlib.sha256(source.read_bytes()).hexdigest()
    required = [results / name for name in ("ml_metrics.csv", "clusters.csv", "topics.csv", "models.joblib", "ml_metadata.json", "mitre.json", "ab_sessions.csv", "ab_stats.json")]
    required += [data / "sessions.csv", data / "honeypot.db"]
    if not force and manifest.get("source_sha256") == signature and all(p.exists() for p in required) and manifest.get("llm_mitre") == llm_mitre:
        print("All saved results match source data. No training repeated.", flush=True)
        return manifest
    frame = parse_logs(source)
    save_sessions(frame, data / "honeypot.db")
    frame.to_csv(data / "sessions.csv", index=False)
    print(f"Parsed {len(frame)} sessions, {int(frame.success.sum())} successful, {frame.attrs['invalid_events']} invalid events", flush=True)
    llm = None
    if llm_mitre:
        from llm import TextLLM
        llm = TextLLM("Real")
    annotate(frame, results, llm)
    run_experiment(results)
    from ml import fingerprint, train
    metadata_path = results / "ml_metadata.json"
    metadata = json.loads(metadata_path.read_text()) if metadata_path.exists() else {}
    if force or metadata.get("fingerprint") != fingerprint(frame) or not all(p.exists() for p in required[:5]):
        train(frame, results, ROOT / ".cache")
    else:
        print("ML artifacts already match processed data; reusing results", flush=True)
    manifest = {"count": count, "seed": seed, "source_sha256": signature, "llm_mitre": llm_mitre,
                "successes": int(frame.success.sum()), "days": 14, "synthetic": True,
                "unique_events": frame.attrs["unique_events"], "invalid_events": frame.attrs["invalid_events"]}
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Complete. Data: {data}; results: {results}", flush=True)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sessions", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--data-dir", default="data")
    parser.add_argument("--results-dir", default="results")
    parser.add_argument("--force", action="store_true", help="Explicitly retrain saved models")
    parser.add_argument("--llm-mitre", action="store_true", help="Request optional API proposals for uncovered commands")
    args = parser.parse_args()
    run(args.sessions, args.seed, args.data_dir, args.results_dir, args.force, args.llm_mitre)
