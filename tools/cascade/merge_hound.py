#!/usr/bin/env python3
"""Мерж LoRA-адаптера Гончей (v312ds) в базу Qwen2.5-Coder-3B → полная модель для vLLM (без LoRA/punica,
не нужен C-компилятор). Запуск: .venv/bin/python tools/cascade/merge_hound.py"""
import os, torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel

BASE = os.environ.get("HOUND_BASE", "Qwen/Qwen2.5-Coder-3B-Instruct")
ADAPTER = os.environ.get("HOUND_ADAPTER", "/root/RedTeam/data/models/hound-surface-adapter-v312ds")
OUT = os.environ.get("HOUND_MERGED", "/root/RedTeam/data/models/hound-merged-v312ds")

tok = AutoTokenizer.from_pretrained(ADAPTER, trust_remote_code=True)
m = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype=torch.float16, device_map="cuda", trust_remote_code=True)
m = PeftModel.from_pretrained(m, ADAPTER)
m = m.merge_and_unload()
m.save_pretrained(OUT, safe_serialization=True)
tok.save_pretrained(OUT)
print(">>> merged ->", OUT, flush=True)
