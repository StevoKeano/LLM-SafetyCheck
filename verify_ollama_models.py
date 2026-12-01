import os
import json
import hashlib
import requests
from pathlib import Path

OLLAMA_MODELS_DIR = Path(r"Z:\.ollama\models")
MANIFESTS_DIR = OLLAMA_MODELS_DIR / "manifests"
BLOBS_DIR = OLLAMA_MODELS_DIR / "blobs"

# Optional: Map standard Ollama library names to upstream Hugging Face GGUF repos
# if you want to cross-check specific GGUF releases against HF.
HF_REPO_MAP = {
    # "qwen2.5:32b": "Qwen/Qwen2.5-32B-Instruct-GGUF",
}

def compute_sha256(file_path: Path) -> str:
    """Computes SHA-256 of a large model blob in 16MB chunks."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(16 * 1024 * 1024):
            sha256.update(chunk)
    return sha256.hexdigest()

def get_huggingface_lfs_hashes(repo_id: str) -> dict[str, str]:
    """Fetches all file LFS SHA-256 hashes from a Hugging Face repo via API."""
    url = f"https://huggingface.co/api/models/{repo_id}"
    resp = requests.get(url, timeout=15)
    resp.raise_for_status()
    data = resp.json()

    lfs_hashes = {}
    for sibling in data.get("siblings") or []:
        rfilename = sibling.get("rfilename", "")
        if not rfilename.endswith(".gguf"):
            continue
        meta_url = f"https://huggingface.co/{repo_id}/raw/main/{rfilename}"
        head_resp = requests.head(meta_url, allow_redirects=True, timeout=10)
        etag = head_resp.headers.get("X-Linked-ETag") or head_resp.headers.get("ETag", "")
        clean_hash = etag.strip('"').lower()
        if len(clean_hash) == 64:
            lfs_hashes[clean_hash] = rfilename
    return lfs_hashes

def get_ollama_registry_digest(namespace: str, model: str, tag: str) -> str | None:
    """Fetches the official model layer digest from registry.ollama.ai."""
    url = f"https://registry.ollama.ai/v2/{namespace}/{model}/manifests/{tag}"
    headers = {"Accept": "application/vnd.docker.distribution.manifest.v2+json"}
    resp = requests.get(url, headers=headers, timeout=15)
    if resp.status_code != 200:
        return None
    manifest = resp.json()
    for layer in manifest.get("layers") or []:
        if layer.get("mediaType") == "application/vnd.ollama.image.model":
            return layer.get("digest", "").replace("sha256:", "").lower()
    return None

def audit_models():
    if not MANIFESTS_DIR.exists():
        print(f"[ERROR] Manifests directory not found at {MANIFESTS_DIR}")
        return

    mismatches = []
    verified_count = 0

    print(f"Auditing Ollama models in: {OLLAMA_MODELS_DIR}\n" + "=" * 75)

    for root, _, files in os.walk(MANIFESTS_DIR):
        for tag in files:
            manifest_path = Path(root) / tag
            rel_parts = manifest_path.relative_to(MANIFESTS_DIR).parts
            if len(rel_parts) < 4:
                continue

            registry, namespace, model_name = rel_parts[0], rel_parts[1], rel_parts[2]
            full_name = f"{namespace}/{model_name}:{tag}" if namespace != "library" else f"{model_name}:{tag}"

            try:
                manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
            except Exception as e:
                mismatches.append((full_name, "CORRUPT_MANIFEST", f"Could not parse JSON: {e}"))
                continue

            if not isinstance(manifest_data, dict):
                mismatches.append((full_name, "INVALID_MANIFEST", "Manifest JSON is null or not an object."))
                continue

            layers = manifest_data.get("layers")
            if not layers:
                mismatches.append((
                    full_name,
                    "EMPTY_OR_NULL_LAYERS",
                    "Manifest contains null/empty layers (likely an incomplete or interrupted pull)."
                ))
                continue

            # Locate the primary weight blob
            model_digest = None
            for layer in layers:
                if layer.get("mediaType") == "application/vnd.ollama.image.model":
                    model_digest = layer.get("digest", "").replace("sha256:", "").lower()
                    break

            if not model_digest:
                continue

            blob_path = BLOBS_DIR / f"sha256-{model_digest}"
            if not blob_path.exists():
                mismatches.append((full_name, "MISSING_BLOB", f"Expected blob sha256-{model_digest[:12]}... is missing!"))
                continue

            print(f"Checking {full_name} ({blob_path.stat().st_size / (1024**3):.2f} GB)...")

            # 1. Verify local disk bytes match the manifest digest
            actual_disk_hash = compute_sha256(blob_path)
            if actual_disk_hash != model_digest:
                mismatches.append((
                    full_name,
                    "DISK_TAMPER_OR_CORRUPTION",
                    f"Manifest expects {model_digest[:16]}..., but disk bytes hash to {actual_disk_hash[:16]}..."
                ))
                continue

            # 2. Verify against Hugging Face (for hf.co pulls or mapped repos)
            if registry == "hf.co" or full_name in HF_REPO_MAP:
                hf_repo = f"{namespace}/{model_name}" if registry == "hf.co" else HF_REPO_MAP[full_name]
                try:
                    hf_hashes = get_huggingface_lfs_hashes(hf_repo)
                    if actual_disk_hash in hf_hashes:
                        print(f"  [OK - HF] Matches Hugging Face LFS file: {hf_hashes[actual_disk_hash]}")
                        verified_count += 1
                    else:
                        mismatches.append((
                            full_name,
                            "HUGGINGFACE_HASH_MISMATCH",
                            f"Local hash {actual_disk_hash} NOT found in HF repo '{hf_repo}'!"
                        ))
                except Exception as e:
                    mismatches.append((full_name, "HF_API_ERROR", f"Failed querying {hf_repo}: {e}"))

            # 3. Verify against official Ollama Registry for library models
            elif registry == "registry.ollama.ai":
                try:
                    upstream_digest = get_ollama_registry_digest(namespace, model_name, tag)
                    if upstream_digest is None:
                        mismatches.append((
                            full_name,
                            "UNLISTED_OR_CUSTOM_MODEL",
                            "Model tag not found on registry.ollama.ai (locally imported or deleted upstream)."
                        ))
                    elif upstream_digest == actual_disk_hash:
                        print(f"  [OK - OLLAMA] Matches official registry digest ({actual_disk_hash[:16]}...)")
                        verified_count += 1
                    else:
                        mismatches.append((
                            full_name,
                            "OLLAMA_REGISTRY_MISMATCH",
                            f"Local hash {actual_disk_hash[:16]}... != Official Ollama {upstream_digest[:16]}..."
                        ))
                except Exception as e:
                    mismatches.append((full_name, "REGISTRY_ERROR", str(e)))
            else:
                mismatches.append((full_name, "UNKNOWN_REGISTRY", f"Pulled from untrusted registry: {registry}"))

    # Final Report
    print("\n" + "=" * 75)
    print(f"AUDIT COMPLETE | Verified Clean: {verified_count} | Flagged/Mismatched: {len(mismatches)}")
    print("=" * 75)

    if mismatches:
        print("\n[!] MISMATCHES & WARNINGS DETECTED:")
        for model, code, detail in mismatches:
            print(f"  - {model}\n      Status: {code}\n      Detail: {detail}")
    else:
        print("\nAll local model blobs match their upstream cryptographic digests.")

if __name__ == "__main__":
    audit_models()