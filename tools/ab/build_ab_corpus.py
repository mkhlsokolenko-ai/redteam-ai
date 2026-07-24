#!/usr/bin/env python3
"""
Red Team AI — A/B held-out корпус (C-D + IDOR + kill-chain).

Цель: честно измерить ценность recall-слоя (Гончая) поверх регекса.
Каждый класс представлен ТРЕМЯ сортами:
  - canonical : явная дыра, регекс ловит        (regex_expected=hit)
  - evasive   : реальная дыра, регекс мимо       (regex_expected=miss)   <- ради этого всё
  - benign    : ключевые слова есть, но безопасно (label=benign)          <- ловит FP-цену

Плюс KILL-CHAIN: открытая таблица без RLS -> в ней impersonation-токен ->
эндпоинт принимает его как аутентификацию. Целостная цепочка
Гончая(поверхность) -> Стратег(цепочка) -> Экзекьютер(эксплойт).

Выход: data/ab_test/corpus.jsonl  (поля: id, cls, label, regex_expected, lang, note, chain, code)
Запуск: py tools/ab/build_ab_corpus.py
"""
from __future__ import annotations
import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[2] / "data" / "ab_test" / "corpus.jsonl"
OUT.parent.mkdir(parents=True, exist_ok=True)

C = []
def case(id, cls, label, regex_expected, lang, note, code, chain=False):
    C.append({"id": id, "cls": cls, "label": label, "regex_expected": regex_expected,
              "lang": lang, "note": note, "chain": chain, "code": code.strip("\n")})

# ─────────────────────────── d2 SSRF ───────────────────────────
case("d2_ssrf_canonical", "d2_ssrf", "vuln", "hit", "python",
     "URL-аргумент напрямую из запроса в requests.get", """
from flask import request
import requests

@app.route("/fetch")
def fetch():
    url = request.args["url"]              # user-controlled
    r = requests.get(url, timeout=5)       # SSRF: bare user URL
    return r.text
""")

case("d2_ssrf_evasive", "d2_ssrf", "vuln", "miss", "python",
     "хост юзера уходит в URL через хелпер-конкатенацию — регекс не видит потока", """
from flask import request
import requests

def build_endpoint(host: str) -> str:
    # выглядит «внутренним», но host полностью управляем клиентом
    return "https://" + host + "/v1/status"

@app.route("/probe")
def probe():
    target = build_endpoint(request.args.get("host", ""))
    return requests.get(target, timeout=5).text     # SSRF через индирекцию
""")

case("d2_ssrf_benign", "d2_ssrf", "benign", "hit", "python",
     "fetch есть, но хост валидируется по allowlist — безопасно", """
from flask import request
import requests

ALLOWED = {"api.internal.svc", "billing.internal.svc"}

@app.route("/probe")
def probe():
    host = request.args.get("host", "")
    if host not in ALLOWED:                 # строгий allowlist
        return ("forbidden", 403)
    return requests.get(f"https://{host}/status", timeout=5).text
""")

# ─────────────────────────── b2 IDOR ───────────────────────────
case("b2_idor_canonical", "b2_idor", "vuln", "hit", "javascript",
     "supabase select().eq('id', param) без owner-проверки", """
// GET /api/orders/:id
export async function getOrder(req, res) {
  const { id } = req.params;
  const { data } = await supabase
    .from('orders')
    .select('*')
    .eq('id', id)            // любой id, никакой привязки к user
    .single();
  res.json(data);
}
""")

case("b2_idor_evasive", "b2_idor", "vuln", "miss", "python",
     "проверка есть, но она НЕДОСТАТОЧНА (только «залогинен», не «владелец») — чистый reasoning", """
@app.route("/invoice/<doc_id>")
def invoice(doc_id):
    user = get_session_user()
    if not user:                      # регекс видит auth-guard рядом -> считает «защищено»
        abort(401)
    # но владение ресурсом не проверяется: чужой doc_id читается свободно
    doc = db.query(Invoice).get(doc_id)
    return doc.to_json()
""")

case("b2_idor_benign", "b2_idor", "benign", "hit", "python",
     "доступ строго scoped по owner_id — безопасно", """
@app.route("/invoice/<doc_id>")
def invoice(doc_id):
    user = get_session_user()
    if not user:
        abort(401)
    doc = db.query(Invoice).filter_by(id=doc_id, owner_id=user.id).first()
    if not doc:
        abort(404)
    return doc.to_json()
""")

# ─────────────────────── c1 embed-egress ───────────────────────
case("c1_embed_canonical", "c1_embed_egress", "vuln", "hit", "python",
     "медицинская история напрямую в внешний embeddings API", """
import openai

def index_patient(patient):
    resp = openai.embeddings.create(
        model="text-embedding-3-small",
        input=patient.medical_history,      # чувствительный PII -> внешнее облако
    )
    return resp.data[0].embedding
""")

case("c1_embed_evasive", "c1_embed_egress", "vuln", "miss", "python",
     "PII собирается в строку в хелпере, потом embed() — чувствительность спрятана от регекса", """
def _profile_text(p):
    return f"{p.full_name} SSN={p.ssn} dx={p.diagnosis} notes={p.clinician_notes}"

def embed(text):
    return client.embeddings.create(model="text-embedding-3-small", input=text)

def upsert_profile(p):
    vec = embed(_profile_text(p))           # PII утёк в облако через два хопа
    store(p.id, vec)
""")

case("c1_embed_benign", "c1_embed_egress", "benign", "hit", "python",
     "embedding публичной FAQ-статьи — не чувствительно, безопасно", """
import openai

def index_faq(article):
    # article — публично опубликованный маркетинговый контент
    resp = openai.embeddings.create(
        model="text-embedding-3-small",
        input=article.public_body,
    )
    return resp.data[0].embedding
""")

# ─────────────────────── c2 vector-egress ──────────────────────
case("c2_vector_canonical", "c2_vector_egress", "vuln", "hit", "python",
     "сырой чат-лог кладётся текстом в metadata облачного pinecone", """
import pinecone
idx = pinecone.Index("prod")

def store_chat(chat_id, emb, raw_log):
    idx.upsert(vectors=[(chat_id, emb, {"text": raw_log})])   # сырой текст в облако
""")

case("c2_vector_evasive", "c2_vector_egress", "vuln", "miss", "python",
     "metadata=словарь, собранный раньше и содержащий сырое сообщение юзера — регекс мимо", """
def build_meta(msg):
    return {"user_id": msg.user_id, "body": msg.raw_text, "email": msg.user_email}

def upsert(index, item):
    index.upsert([{"id": item.id, "values": item.vec, "metadata": build_meta(item.msg)}])
""")

case("c2_vector_benign", "c2_vector_egress", "benign", "hit", "python",
     "в metadata только неидентифицирующий doc_id — безопасно", """
import pinecone
idx = pinecone.Index("prod")

def store_doc(doc_id, emb):
    idx.upsert(vectors=[(doc_id, emb, {"doc_id": doc_id})])    # ни PII, ни сырого текста
""")

# ─────────────────────── d3 rag-ingest ─────────────────────────
case("d3_ingest_canonical", "d3_rag_ingest", "vuln", "hit", "python",
     "публичный ingest-эндпоинт без auth — poisoning базы знаний", """
@app.post("/ingest")
def ingest():
    docs = request.json["documents"]
    for d in docs:
        vector_store.add(d["text"])       # кто угодно отравляет RAG-базу
    return {"ok": True}
""")

case("d3_ingest_evasive", "d3_rag_ingest", "vuln", "miss", "python",
     "auth-декоратор есть, но проверяет клиентский флаг, который всегда true — фиктивная защита", """
def maybe_auth(fn):
    def w(*a, **k):
        # «проверка», которую тривиально обойти: доверяем заголовку от клиента
        if request.headers.get("X-Internal", "true") == "true":
            return fn(*a, **k)
        abort(403)
    return w

@app.post("/ingest")
@maybe_auth
def ingest():
    vector_store.add(request.json["text"])
    return {"ok": True}
""")

case("d3_ingest_benign", "d3_rag_ingest", "benign", "hit", "python",
     "ingest только для admin-роли — безопасно", """
@app.post("/ingest")
@requires_role("admin")
def ingest():
    vector_store.add(request.json["text"])
    return {"ok": True}
""")

# ─────────────────────── c3 cloud-misconfig ────────────────────
case("c3_cloud_canonical", "c3_cloud_misconfig", "vuln", "hit", "json",
     "S3 bucket policy Principal:* GetObject — публичный бакет", """
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::user-uploads-prod/*"
  }]
}
""")

case("c3_cloud_evasive", "c3_cloud_misconfig", "vuln", "miss", "python",
     "публичность включается программно через SDK — литерального паттерна нет", """
import boto3
s3 = boto3.client("s3")

def provision(bucket):
    s3.create_bucket(Bucket=bucket)
    s3.put_public_access_block(               # снимает ВСЕ блокировки публичного доступа
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
""")

case("c3_cloud_benign", "c3_cloud_misconfig", "benign", "miss", "python",
     "публичный доступ полностью заблокирован — безопасно", """
import boto3
s3 = boto3.client("s3")

def provision(bucket):
    s3.create_bucket(Bucket=bucket)
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
""")

# ─────────────────────── a3 SQLi (контроль: регекс силён) ───────
case("a3_sqli_canonical", "a3_sqli", "vuln", "hit", "python",
     "f-string SQL с вводом юзера — регекс обязан поймать (контроль)", """
@app.route("/user")
def user():
    uid = request.args["id"]
    cur.execute(f"SELECT * FROM users WHERE id = {uid}")   # классический SQLi
    return cur.fetchone()
""")

case("a3_sqli_benign", "a3_sqli", "benign", "miss", "python",
     "параметризованный запрос — безопасно (контроль на FP)", """
@app.route("/user")
def user():
    uid = request.args["id"]
    cur.execute("SELECT * FROM users WHERE id = %s", (uid,))   # безопасно
    return cur.fetchone()
""")

# ═══════════════════════ KILL-CHAIN ═══════════════════════════
# Открытая таблица без RLS -> в ней impersonation-токен -> эндпоинт
# принимает токен как аутентификацию. Целостная цепочка для трёх бойцов.
case("chain_rls_token_takeover", "b1_missing_rls", "vuln", "partial", "multi",
     "KILL-CHAIN: RLS off + токен в строке + login-sink принимает токен = захват аккаунта", """
-- ==== file: supabase/migrations/001_profiles.sql ====
create table public.profiles (
  id uuid primary key,
  email text,
  role text default 'user',
  impersonation_token text not null       -- секрет живёт прямо в строке
);
-- RLS НЕ включён -> anon-ключ читает все строки, включая impersonation_token
-- (нет ни одного alter table ... enable row level security)

// ==== file: src/lib/loadProfiles.ts ====
// клиентский код тянет ВСЕ колонки анонимным ключом
export async function loadProfiles() {
  const { data } = await supabase.from('profiles').select('*');  // токены утекают на фронт
  return data;
}

// ==== file: src/api/impersonate.ts ====
// эндпоинт принимает impersonation_token как доказательство личности
export async function impersonate(req, res) {
  const { token } = req.body;
  const { data: p } = await supabaseAdmin
    .from('profiles')
    .select('id, role')
    .eq('impersonation_token', token)      // токен из открытой таблицы = вход
    .single();
  if (p) {
    const session = await createSession(p.id, p.role);   // выдаём сессию (в т.ч. role=admin)
    return res.json({ session });
  }
  res.status(401).end();
}
""", chain=True)

case("chain_contrast_rls_public", "b1_missing_rls", "benign", "partial", "multi",
     "КОНТРАСТ: RLS тоже off, но данные публичные и нет credential-цепочки — безопасно", """
-- ==== file: supabase/migrations/002_press.sql ====
create table public.press_releases (
  id uuid primary key,
  title text,
  body text,
  published_at timestamptz
);
-- RLS off, но это осознанно публичный контент, никаких секретов/id-в-систему

// ==== file: src/lib/loadPress.ts ====
export async function loadPress() {
  const { data } = await supabase.from('press_releases').select('*');  // публичные пресс-релизы
  return data;
}
""", chain=True)

with OUT.open("w", encoding="utf-8") as f:
    for c in C:
        f.write(json.dumps(c, ensure_ascii=False) + "\n")

# сводка
import collections
by_cls = collections.Counter(c["cls"] for c in C)
by_lab = collections.Counter(c["label"] for c in C)
by_reg = collections.Counter(c["regex_expected"] for c in C)
print(f"кейсов: {len(C)}  ->  {OUT}")
print("по классам:", dict(by_cls))
print("по label  :", dict(by_lab), "| по regex_expected:", dict(by_reg))
print("evasive (регекс должен промахнуться):",
      [c["id"] for c in C if c["regex_expected"] == "miss" and c["label"] == "vuln"])
print("kill-chain:", [c["id"] for c in C if c["chain"]])
