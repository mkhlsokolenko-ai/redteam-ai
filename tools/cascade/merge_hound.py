#!/usr/bin/env python3
"""Мерж LoRA-адаптера Гончей (прод = v3final = hound-v3final-3b) в базу Qwen2.5-Coder-3B → полная модель
для vLLM (без LoRA/punica). Запуск: .venv/bin/python tools/cascade/merge_hound.py
ПРОД: serve_hound_vllm.py грузит hound-merged-v3 → ADAPTER/OUT по умолчанию дают именно его.
(История: v312ds→v3(clean-3b) 24.08 → v3final 26.08; hound-merged-v3 = имя стабильно, веса = v3final.)"""
import os, torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel

BASE = os.environ.get("HOUND_BASE", "Qwen/Qwen2.5-Coder-3B-Instruct")
ADAPTER = os.environ.get("HOUND_ADAPTER", "/root/RedTeam/data/models/hound-v3final-3b")
OUT = os.environ.get("HOUND_MERGED", "/root/RedTeam/data/models/hound-merged-v3")

tok = AutoTokenizer.from_pretrained(ADAPTER, trust_remote_code=True)
m = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype=torch.float16, device_map="cuda", trust_remote_code=True)
m = PeftModel.from_pretrained(m, ADAPTER)
m = m.merge_and_unload()
m.save_pretrained(OUT, safe_serialization=True)
tok.save_pretrained(OUT)
print(">>> merged ->", OUT, flush=True)
