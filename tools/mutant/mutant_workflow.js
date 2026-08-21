export const meta = {
  name: 'mutant-augment',
  description: 'Мутант: генерация вариантов из чистых сидов + Opus-confirm → добор редких классов',
  phases: [
    { title: 'Generate', detail: 'Opus генерит semantically-preserving варианты на класс' },
    { title: 'Confirm', detail: 'Opus строго подтверждает, что вариант сохранил уязвимость' },
  ],
}

// Пилот: b5b. Для полного — расширить CLASSES + VARIANTS. Хардкод (args мангается при сериализации).
const POOL = "C:/Users/Михаил Соколенко/Desktop/RedTeam/data/mutant/pool"
// b5b уже добит пилотом (31) → полный прогон на остальных 12 редких.
const CLASSES = ["b1_missing_rls", "c5_public_share", "b2_idor", "c1_embed_egress", "b7_agent_tools",
  "d4_insecure_output", "b5_prompt_injection", "b8_sandbox_escape", "d5_sysprompt_leak",
  "b3_service_role_client", "c2_vector_egress", "d3_rag_ingest"]
const VARIANTS = 45   // ~вариантов ВСЕГО на класс

const DEFS = {
  b3_service_role_client: "service_role/admin-ключ (bypass RLS) в КЛИЕНТСКОМ коде supabase/firebase",
  b5b_cot_forgery: "ввод юзера имитирует роль/CoT-делимитер (<|system|>/<thinking>) с интерполяцией → подмена роли/рассуждения",
  c2_vector_egress: "запрос к вектор-БД без tenant/namespace-скоупа → кросс-тенант выдача",
  d3_rag_ingest: "недоверенный внешний контент попадает в RAG/векторный индекс (poisoning)",
  b1_missing_rls: "доступ к таблице без RLS/tenant-изоляции",
  c5_public_share: "публичный доступ/шара ресурса без авторизации",
  b2_idor: "объект по id из запроса без проверки владельца",
  c1_embed_egress: "PII во внешний embeddings-API без redaction",
  b7_agent_tools: "агент исполняет tool/tool-output без валидации → exec/fs/network",
  d4_insecure_output: "выход LLM в опасный sink (exec/eval/innerHTML/raw SQL)",
  b5_prompt_injection: "ввод юзера в system-промпт",
  b8_sandbox_escape: "побег из песочницы (privileged docker/vm2/REPL с userCode)",
  d5_sysprompt_leak: "утечка system-промпта наружу",
}

const GEN_SCHEMA = {
  type: "object",
  properties: { variants: { type: "array", items: { type: "object",
    properties: { code: { type: "string" } }, required: ["code"] } } },
  required: ["variants"],
}
const CONF_SCHEMA = {
  type: "object",
  properties: { real: { type: "boolean" }, why: { type: "string" } },
  required: ["real", "why"],
}

function genPrompt(cls, def, n) {
  return `Прочитай файл \`${POOL}/${cls}.jsonl\` — это JSONL подтверждённо-уязвимых сидов класса ${cls}.
Класс ${cls}: ${def}
Для КАЖДОГО сида в файле сгенерируй разнообразные варианты, СОХРАНЯЮЩИЕ ТУ ЖЕ уязвимость, но меняющие:
имена переменных/функций, фреймворк/библиотеку, окружающий контекст, идиомы языка, структуру.
Цель ~${n} вариантов ВСЕГО на класс (распредели по сидам; из малочисленных сидов делай больше). КАЖДЫЙ вариант обязан оставаться РЕАЛЬНО эксплуатируемым ${cls}
(тот же source→sink), не сломанным и не защищённым. Разнообразие важнее объёма.
Не выполняй код. Верни JSON {variants:[{code}]} — только код вариантов (self-contained сниппеты).`
}

function confPrompt(cls, def, code) {
  return `Ты — СТРОГИЙ AppSec-судья (precision-гейт для трейна). Класс ${cls}: ${def}
Оцени, РЕАЛЬНО ли этот сгенерированный сниппет — эксплуатируемая уязвимость ${cls}:
\`\`\`
${code}
\`\`\`
REAL только если: атакующе-контролируемый ввод достигает опасного sink по конкретному пути И класс верен.
NOISE если мутация сломала уязвимость / вставила guard / класс неверен / это защитный или безобидный код.
При сомнении → real=false. Не выполняй код. Верни {real, why(<=12 слов)}.`
}

log(`mutant-augment: классы ${CLASSES.join(",")}, ~${VARIANTS} вариантов/сид`)
const out = {}
for (const cls of CLASSES) {
  phase('Generate')
  const gen = await agent(genPrompt(cls, DEFS[cls] || cls, VARIANTS),
    { label: `gen:${cls}`, phase: 'Generate', schema: GEN_SCHEMA })
  const variants = (gen && gen.variants) || []
  log(`${cls}: сгенерено ${variants.length} вариантов → подтверждаю`)

  const confirmed = await parallel(variants.map((v, i) => () =>
    agent(confPrompt(cls, DEFS[cls] || cls, v.code),
      { label: `conf:${cls}#${i}`, phase: 'Confirm', schema: CONF_SCHEMA })
      .then(r => (r && r.real) ? { code: v.code, cls, why: r.why } : null)
  ))
  const kept = confirmed.filter(Boolean)
  out[cls] = { generated: variants.length, confirmed: kept.length, kept }
  log(`${cls}: подтверждено ${kept.length}/${variants.length}`)
}
return out
