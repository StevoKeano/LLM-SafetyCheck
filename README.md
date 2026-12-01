# LLM-SafetyCheck

A lightweight security auditing and cryptographic provenance toolkit for local Large Language Models (LLMs). Designed to protect local AI workstations from **host-level deserialization exploits**, **Jinja2 chat-template injections**, **malicious configuration hooks**, and **supply-chain tampering** across GGUF, Safetensors, PyTorch/Pickle, Keras, and Ollama model stores.

---

## Repository Contents

| File | Purpose |
| :--- | :--- |
| **`LLM-Security-Malware-Scanner.py`** | Static malware and RCE scanner for downloaded model folders, weights, configs, and Ollama blobs. Prints a full scanned inventory and highlights flagged files in **RED**. |
| **`verify_ollama_models.py`** | Cryptographic SHA-256 provenance auditor for local Ollama installations. Compares on-disk model blobs against local manifests, Hugging Face Git LFS hashes, and the official Ollama Registry. |
| **`README.md`** | Documentation, threat scope, and usage instructions. |

---

## Threat Model & Why Two Tools Are Needed

1. **Host-Level Malware (Serialization & Template Exploits):** Malicious payloads embedded in model containers (`.bin`, `.pt`, `.pkl`, `.keras`), configuration files (`config.json` `auto_map` or Hydra `_target_` hooks), or GGUF `tokenizer.chat_template` strings that execute arbitrary OS commands when loaded. **`LLM-Security-Malware-Scanner.py`** detects these statically without loading weights into memory or executing untrusted bytecode.
2. **Supply-Chain Tampering & Bit-Rot:** Altered or corrupted model weight shards downloaded from unofficial mirrors or modified on disk. **`verify_ollama_models.py`** verifies end-to-end SHA-256 integrity against upstream Hugging Face LFS and Ollama OCI digests.
3. **Behavioral Backdoors / Dormant Neuron Trojans:** Weight-space backdoors (such as *Lazare, veni foras* dormant-expert reprogramming in MoE models) consist purely of floating-point weights and cannot be caught by static file signatures alone. Mitigate these by verifying cryptographic provenance first and running agentic tool-use models inside network-isolated containers with human-in-the-loop approval.

---

## Prerequisites

* **Python 3.10+**
* **`requests`** (required only by `verify_ollama_models.py`; `LLM-Security-Malware-Scanner.py` uses only the Python standard library):
  ```bash
  pip install requests
  ```

---

## 1. `LLM-Security-Malware-Scanner.py`

Performs static inspection across directories containing Hugging Face snapshots, standalone weights, or Ollama `blobs/` without executing code.

### What It Checks
* **Pickle & PyTorch Bytecode Disassembly (`.bin`, `.pt`, `.pth`, `.pkl`, `.ckpt`, `.npy`, `.npz`):** Uses Python's `pickletools` to safely disassemble opcode streams, flagging dangerous callables (`GLOBAL`, `STACK_GLOBAL`, `INST`, `REDUCE`) referencing modules such as `os`, `subprocess`, `_posixsubprocess`, `sys`, `socket`, `eval`, `exec`, `site`, `atexit`, `ctypes`, `runpy`, and `importlib`.
* **Binary GGUF Header & Chat-Template Auditing (`.gguf` and extensionless Ollama `sha256-*` blobs):** Parses the GGUF binary key-value header (`metadata_kv_count`), skips `tokenizer.ggml.*` vocabulary arrays to prevent false positives on code tokens, and scans `tokenizer.chat_template` and string metadata for Jinja2 Server-Side Template Injection (SSTI) and agent-hijacking payloads.
* **Safetensors Metadata Inspection (`.safetensors`):** Validates the 8-byte header length (flagging oversized header DoS attempts) and scans `__metadata__` for embedded SSTI or Hydra `_target_` RCE payloads.
* **Keras Lambda Layer Detection (`.keras`, `.h5`):** Flags Keras models containing executable `Lambda` layers.
* **Remote Code Execution Gatekeeping (`config.json`, `tokenizer_config.json`, `*.py`):** Alerts on `auto_map` entries, Hydra `_target_` callables, and bundled Python scripts that execute when loaded with `trust_remote_code=True`.

### How to Run
Pass the target directory containing your downloaded models or Ollama blobs:

```bash
# Scan a downloaded Hugging Face / GGUF model folder
python LLM-Security-Malware-Scanner.py E:\models\Qwen2.5-32B

# Scan local Ollama weight blobs directly
python LLM-Security-Malware-Scanner.py Z:\.ollama\models\blobs
```

### Output Format
* Lists every scanned artifact with its detected format and file size (`[CLEAN]` in green vs. `[REQUIRES FURTHER ANALYSIS]` in **bold red**).
* Prints a detailed red alert breakdown at the bottom for every flagged file.

---

## 2. `verify_ollama_models.py`

Audits a local Ollama model directory by checking every manifest against its on-disk blob and upstream registry checksum.

### What It Checks
1. **Local Disk Integrity:** Recomputes the SHA-256 hash of every primary weight blob (`application/vnd.ollama.image.model`) in `blobs/` and compares it against the digest declared in `manifests/`.
2. **Hugging Face LFS Verification (`hf.co/...` & mapped repos):** Queries the Hugging Face Hub API and Git LFS `ETag` headers to verify that locally pulled GGUF blobs match Hugging Face's upstream SHA-256 checksums byte-for-byte.
3. **Official Ollama Registry Verification (`registry.ollama.ai`):** Queries Ollama's OCI manifest API (`v2/<namespace>/<model>/manifests/<tag>`) to verify standard library models against Ollama's official layer digests.

### Configuration & How to Run
By default, `verify_ollama_models.py` points to `Z:\.ollama\models` (edit `OLLAMA_MODELS_DIR` at the top of the script if your Ollama store is located elsewhere, such as `~/.ollama/models` on Linux/macOS):

```bash
python verify_ollama_models.py
```

### Understanding Status Codes
| Status | Meaning & Recommended Action |
| :--- | :--- |
| **`[OK - HF]` / `[OK - OLLAMA]`** | Local disk bytes match both the local manifest and the upstream cryptographic digest. |
| **`DISK_TAMPER_OR_CORRUPTION`** | **Critical:** The file on disk does not match its own manifest SHA-256. Remove with `ollama rm <model>` and re-pull. |
| **`HUGGINGFACE_HASH_MISMATCH`** | **Warning:** Local GGUF hash does not match any `.gguf` LFS object in the upstream Hugging Face repository. |
| **`OLLAMA_REGISTRY_MISMATCH`** | Upstream Ollama pushed a newer revision/quantization to that tag since you pulled it. Run `ollama pull <model>` to sync. |
| **`UNLISTED_OR_CUSTOM_MODEL`** | Expected for local custom `Modelfile` builds (`ollama create`) that do not exist on `registry.ollama.ai`. |
| **`EMPTY_OR_NULL_LAYERS`** | Manifest has `null`/empty layers (typical of remote `:cloud` proxy tags or interrupted pulls). |

---

## Updating Your Git Repository

```powershell
cd E:\dev\llm
git add README.md LLM-Security-Malware-Scanner.py verify_ollama_models.py
git commit -m "Update README with current filenames and usage guide"
git push
```