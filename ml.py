"""Four real CPU clustering experiments; only the offline pipeline trains models."""
import hashlib
import json
import os
import time
from pathlib import Path

os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
os.environ.setdefault("HF_HUB_DISABLE_XET", "1")

import joblib
import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.metrics import adjusted_rand_score, davies_bouldin_score, normalized_mutual_info_score, silhouette_score
from sklearn.preprocessing import StandardScaler, normalize

from preprocessing import NUMERIC

SEED = 42
MODEL = "sentence-transformers/all-MiniLM-L6-v2"


def fingerprint(frame):
    return hashlib.sha256(frame.to_csv(index=False).encode()).hexdigest()


def cluster_metrics(features, labels, truth):
    keep = labels != -1
    clusters = len(set(labels[keep]))
    valid = clusters > 1 and clusters < int(keep.sum())
    return {"clusters": clusters, "noise_fraction": float(np.mean(~keep)),
            "silhouette": float(silhouette_score(features[keep], labels[keep], sample_size=min(1000, int(keep.sum())), random_state=SEED)) if valid else None,
            "davies_bouldin": float(davies_bouldin_score(features[keep], labels[keep])) if valid else None,
            "ARI": float(adjusted_rand_score(truth, labels)), "NMI": float(normalized_mutual_info_score(truth, labels))}


def train(frame, output="results", cache=".cache"):
    # Heavy imports happen here, never in the Streamlit process.
    import torch
    from bertopic import BERTopic
    from hdbscan import HDBSCAN
    from sentence_transformers import SentenceTransformer
    from umap import UMAP

    torch.set_num_threads(max(1, min(4, os.cpu_count() or 1)))
    output, cache = Path(output), Path(cache)
    output.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    texts = frame.text.tolist()
    scaler = StandardScaler()
    numbers = scaler.fit_transform(np.log1p(frame[NUMERIC].fillna(0).to_numpy(dtype=float)))
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), max_features=2000, sublinear_tf=True)
    sparse = vectorizer.fit_transform(texts)
    svd = TruncatedSVD(n_components=min(48, sparse.shape[1] - 1, len(frame) - 1), random_state=SEED)
    tfidf = normalize(svd.fit_transform(sparse))
    digest = hashlib.sha256((MODEL + json.dumps(texts)).encode()).hexdigest()
    embedding_path = cache / f"embeddings-{digest}.npy"
    if embedding_path.exists():
        embeddings = np.load(embedding_path)
        print("Using cached MiniLM embeddings", flush=True)
    else:
        print("Loading all-MiniLM-L6-v2 on CPU (first run downloads model)", flush=True)
        encoder = SentenceTransformer(MODEL, device="cpu", cache_folder=str(cache / "models"))
        embeddings = encoder.encode(texts, batch_size=64, normalize_embeddings=True, show_progress_bar=True, device="cpu")
        np.save(embedding_path, embeddings)
        del encoder
    models, metrics = {"scaler": scaler, "tfidf": vectorizer, "svd": svd}, []
    assignments = frame[["session_id", "behavior", "command_count", "duration", "success"]].copy()
    for name, text_features in (("TF-IDF", tfidf), ("MiniLM", embeddings)):
        # Equal text block normalization; numeric block has explicit fixed weight.
        features = np.hstack([text_features, .35 * numbers]).astype("float32")
        for algorithm in ("K-Means", "HDBSCAN"):
            started = time.perf_counter()
            model = (KMeans(n_clusters=6, n_init=10, random_state=SEED) if algorithm == "K-Means" else
                     HDBSCAN(min_cluster_size=max(5, min(20, len(frame) // 20)), min_samples=5, metric="euclidean", core_dist_n_jobs=1))
            labels = model.fit_predict(features)
            key = f"{name} + {algorithm}"
            metrics.append({"experiment": key, **cluster_metrics(features, labels, frame.behavior),
                            "fit_seconds": round(time.perf_counter() - started, 3)})
            assignments[key] = labels
            models[key] = model
            print(f"{key}: {metrics[-1]}", flush=True)
        reducer = UMAP(n_components=2, n_neighbors=15, min_dist=.12, random_state=SEED, n_jobs=1)
        coords = reducer.fit_transform(features)
        assignments[f"{name}_x"], assignments[f"{name}_y"] = coords[:, 0], coords[:, 1]
        models[f"umap_{name}"] = reducer
    print("Interpreting command topics with BERTopic", flush=True)
    topic_model = BERTopic(embedding_model=None,
                          umap_model=UMAP(n_components=5, n_neighbors=15, min_dist=0, random_state=SEED, n_jobs=1),
                          hdbscan_model=HDBSCAN(min_cluster_size=max(5, min(20, len(frame) // 20)), min_samples=5, core_dist_n_jobs=1),
                          vectorizer_model=CountVectorizer(ngram_range=(1, 2), min_df=1),
                          calculate_probabilities=False, verbose=False)
    topics, _ = topic_model.fit_transform(texts, embeddings=embeddings)
    assignments["topic"] = topics
    topic_model.get_topic_info().to_csv(output / "topics.csv", index=False)
    models["bertopic"] = topic_model
    joblib.dump(models, output / "models.joblib", compress=3)
    assignments.to_csv(output / "clusters.csv", index=False)
    pd.DataFrame(metrics).to_csv(output / "ml_metrics.csv", index=False)
    (output / "ml_metadata.json").write_text(json.dumps({"fingerprint": fingerprint(frame), "seed": SEED,
        "embedding_model": MODEL, "device": "cpu", "numeric_features": NUMERIC, "numeric_weight": .35,
        "text_features": "TF-IDF(1,2) + SVD<=48 or MiniLM 384; L2 normalized",
        "labels_used_as_features": False,
        "metrics_policy": "Silhouette/DB exclude HDBSCAN noise; ARI/NMI include noise and all sessions. No-command sessions are retained.",
        "parameters": {"KMeans": {"k": 6, "n_init": 10}, "HDBSCAN": {"min_samples": 5, "min_cluster_size": max(5, min(20, len(frame) // 20))},
                       "UMAP": {"neighbors": 15, "min_dist": .12}}}, indent=2), encoding="utf-8")
    return metrics
