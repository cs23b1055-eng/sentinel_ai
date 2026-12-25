#!/usr/bin/env bash
# Runs a small local model for the AI Assistant. Nothing leaves this computer.
# The first run builds llama.cpp and downloads about 1.1 GB; later runs start at once.
set -euo pipefail
deps="$(cd "$(dirname "$0")/.." && pwd)/.deps"
model="$deps/models/qwen2.5-1.5b-instruct-q4_k_m.gguf"
port="${PORT:-8642}"
mkdir -p "$deps/models"
[ -x "$deps/llm-venv/bin/python" ] || python3 -m venv "$deps/llm-venv"
"$deps/llm-venv/bin/python" -c 'import llama_cpp.server' 2>/dev/null ||
  "$deps/llm-venv/bin/pip" install 'llama-cpp-python[server]' huggingface_hub
[ -f "$model" ] || "$deps/llm-venv/bin/python" -c \
  "from huggingface_hub import hf_hub_download as d; d('Qwen/Qwen2.5-1.5B-Instruct-GGUF','qwen2.5-1.5b-instruct-q4_k_m.gguf',local_dir='$deps/models')"
echo "In SentinelAI > Settings: provider = openai, endpoint = http://127.0.0.1:$port/v1/chat/completions"
echo "Press Ctrl+C to stop."
cd "$deps"
exec ./llm-venv/bin/python -m llama_cpp.server --model "$model" --host 127.0.0.1 --port "$port" --n_ctx 8192
