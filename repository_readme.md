# Local LLM Security & Provenance Suite

A lightweight Python security auditing toolkit designed to protect local AI workstations from **host-level deserialization exploits**, **template injections**, and **supply-chain tampering** when running open-weights models (DeepSeek, Qwen, Llama, Mistral, etc.).

## Overview

When downloading open-weights LLMs from third-party repositories or community quantizers, models carry two distinct classes of security risk:
1. **Host-Level Serialization Exploits:** Malicious payloads embedded in `.bin`/`.pt`/`.pkl` files, `auto_map` Python scripts, or GGUF Jinja2 chat templates that execute arbitrary code on your machine upon loading.
2. **Supply-Chain & Weight Tampering:** Altered GGUF/Safetensors shards or backdoored Mixture-of-Experts (MoE) checkpoints (such as dormant-neuron attacks like *Lazare, veni foras*) distributed via typo-squatted or compromised repositories.

This repository provides two standalone utilities to audit raw model directories and local Ollama model stores before execution.

---

## Tools Included

### 1. `scan_llm.py` — Static Model & Malware Scanner
Performs deep static inspection of raw downloaded model directories (Hugging Face snapshots, PyTorch checkpoints, and standalone GGUF/Safetensors files) without loading tensors into memory or executing untrusted code.

* **Pickle & PyTorch Bytecode Disassembly (`.bin`, `.pt`, `.pth`, `.pkl`, `.ckpt`):** Safely disassembles opcode streams using Python's `pickletools` to flag arbitrary code execution primitives (`GLOBAL`, `STACK_GLOBAL`, `INST`, `REDUCE`) referencing dangerous modules (`os`, `subprocess`, `socket`, `eval`, `ctypes`, etc.).
* **GGUF & Tokenizer Template Auditing (`.gguf`, `tokenizer_config.json`):** Validates GGUF magic headers and scans embedded Jinja2 chat templates for Server-Side Template Injection (SSTI) and agent-hijacking patterns (`__subclasses__`, `__globals__`, shell reverse-connect payloads).
* **Safetensors Header Verification (`.safetensors`):** Parses the 8-byte little-endian header length and JSON metadata block to detect oversized header Denial-of-Service (DoS) payloads and suspicious metadata strings.
* **Remote Code Execution (RCE) Gatekeeping (`config.json`, `*.py`):** Flags `auto_map` hooks and bundled Python scripts that execute arbitrary code if loaded with `trust_remote_code=True`.

### 2. `verify_ollama_models.py` — Ollama & Hugging Face SHA-256 Provenance Auditor
Audits local Ollama model stores (e.g., `Z:\.ollama\models`) by verifying both on-disk byte integrity and cryptographic provenance against upstream registries.

* **Local Disk Integrity Check:** Parses every JSON manifest in `manifests/` and recomputes the SHA-256 digest of its primary weight blob (`application/vnd.ollama.image.model`) in `blobs/` to detect drive corruption or post-download tampering.
* **Hugging Face LFS Verification (`hf.co` & mapped repos):** Queries the Hugging Face Hub API and Git LFS `ETag` headers to confirm that locally stored GGUF blobs match upstream Hugging Face SHA-256 checksums byte-for-byte.
* **Official Ollama Registry Verification (`registry.ollama.ai`):** Queries Ollama's OCI distribution manifest API (`v2/.../manifests/<tag>`) to verify that standard library models match Ollama's official layer digests.
* **Resilient Manifest Parsing:** Safely handles interrupted pulls (`"layers": null`), missing blobs, custom local `Modelfile` builds, and third-party registries.

---

## Installation

Requires **Python 3.10+**.

`scan_llm.py` uses only the Python standard library. `verify_ollama_models.py` requires `requests`:

```bash
pip install requests
```

---

## Usage

### Scanning a Downloaded Model Directory
Point `scan_llm.py` at any local Hugging Face snapshot folder or directory containing `.gguf`, `.safetensors`, `.bin`, or `.pt` files:

```bash
python scan_llm.py /path/to/downloaded/model_folder
```

### Auditing Local Ollama Models
Configure `OLLAMA_MODELS_DIR` at the top of `verify_ollama_models.py` (defaults to `Z:\.ollama\models`) and run:

```bash
python verify_ollama_models.py
```

#### Interpreting Auditor Status Codes
* **`[OK - HF]` / `[OK - OLLAMA]`**: On-disk blob SHA-256 matches the local manifest and the official upstream registry.
* **`DISK_TAMPER_OR_CORRUPTION`**: The blob on disk does not match its manifest SHA-256 (file modified or corrupted). Remove with `ollama rm <model>` and re-pull.
* **`HUGGINGFACE_HASH_MISMATCH`**: Local GGUF SHA-256 does not match any file in the target Hugging Face repository.
* **`UNLISTED_OR_CUSTOM_MODEL`**: Expected for local custom `Modelfile` builds not hosted on `registry.ollama.ai`.
* **`EMPTY_OR_NULL_LAYERS`**: Manifest has `null` layers, typically caused by an interrupted `ollama pull`.

---

## Defense-in-Depth Best Practices

Static scanners and hash verifiers protect against file-level malware and tampered downloads, but **cannot detect subtle weight-level neural backdoors** (such as reprogrammed dormant MoE experts). When running local LLMs with agentic tool access:

1. **Prefer `.safetensors` and `.gguf`** over legacy `.bin` or `.pt` pickle checkpoints.
2. **Avoid `trust_remote_code=True`** unless you have manually audited every `.py` file in the repository.
3. **Sandbox Agent Execution:** Run local inference and tool-calling agents inside rootless containers (Docker/Podman) with `--network=none` and require human-in-the-loop approval before executing shell commands or file writes.