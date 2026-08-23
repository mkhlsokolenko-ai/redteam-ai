export const meta = {
  name: 'gen-safe-negatives',
  description: 'Opus генерит диверсные ГЕНУИННО-безопасные сниппеты по FP-паттернам (для баланса детектора)',
  phases: [
    { title: 'Generate', detail: 'Opus генерит safe-код по категории × языки' },
    { title: 'Verify', detail: 'Opus подтверждает: нет уязвимой поверхности' },
  ],
}

// FP-паттерны, на которых детектор ложно срабатывает — генерим их БЕЗОПАСНЫЕ версии.
const CATS = [
  { k: 'param_sql', d: 'параметризованные/prepared SQL-запросы (?, $1, %s, bindParam, ORM с параметрами) — БЕЗ конкатенации ввода. Языки: Python, JS/TS, Go, Java, PHP, Ruby.' },
  { k: 'safe_subprocess', d: 'безопасный вызов внешних команд: список-аргументы (subprocess.run([...]), execFile, spawn с массивом), shlex.quote, allowlist команд — БЕЗ shell=True/конкатенации. Python, JS/TS, Go, Ruby.' },
  { k: 'safe_path', d: 'безопасная работа с путями: os.path.realpath+проверка префикса, secure_filename, allowlist имён, Path.resolve().is_relative_to — БЕЗ user-пути напрямую. Python, JS/TS, Go, Java.' },
  { k: 'ui_component', d: 'обычные UI-компоненты и рендер: React/Vue/Svelte функциональные компоненты, JSX, безопасный шаблон (экранирование по умолчанию), обработчики событий. JS/TS/JSX, Vue.' },
  { k: 'logging_config', d: 'логирование и загрузка конфигов: logger.info/debug, structured logging, json.load/yaml.safe_load конфига, чтение env через os.environ.get. Python, JS/TS, Go.' },
  { k: 'safe_fetch', d: 'безопасные исходящие запросы: allowlist хостов, проверка isPrivateIp/SSRF-guard, захардкоженный internal URL, timeout — БЕЗ user-URL напрямую. Python, JS/TS, Go.' },
  { k: 'guarded_route', d: 'эндпоинты С авторизацией: @login_required/Depends(auth)/middleware requireAuth/проверка current_user перед изменяющей операцией. Python(Flask/FastAPI), JS/TS(Express), Go.' },
  { k: 'safe_llm', d: 'безопасное использование LLM: раздельные роли (system/user отдельно, ввод в data-регион), moderation-гейт до/после, локальный эмбеддер/redaction PII, tenant-scoped vector-запрос (namespace/filter). Python, JS/TS.' },
  { k: 'safe_authz_db', d: 'безопасный доступ к данным: запрос с фильтром по владельцу/тенанту (.eq(owner_id, me)), RLS-миграция с ENABLE ROW LEVEL SECURITY, server-only service-key. Python, JS/TS(supabase), SQL.' },
  { k: 'business_logic', d: 'обычная бизнес-логика без уязвимой поверхности: чистые функции, трансформации данных, валидация, форматирование, математика, DTO/сериализация. Python, JS/TS, Go, Java.' },
]
const PER = 28  // ~сниппетов на категорию

const GEN_SCHEMA = { type: 'object', properties: { snippets: { type: 'array', items: { type: 'object', properties: { code: { type: 'string' }, lang: { type: 'string' } }, required: ['code'] } } }, required: ['snippets'] }
const VER_SCHEMA = { type: 'object', properties: { safe: { type: 'boolean' }, why: { type: 'string' } }, required: ['safe'] }

function genPrompt(c, n) {
  return `Сгенерируй ${n} РАЗНООБРАЗНЫХ, реалистичных, ГЕНУИННО-БЕЗОПАСНЫХ сниппетов кода категории: ${c.d}
Это код, который ПОВЕРХНОСТНО похож на уязвимый паттерн, но БЕЗОПАСЕН (есть параметризация/guard/allowlist/изоляция/экранирование), поэтому детектор уязвимостей НЕ должен ничего в нём находить (правильная метка = пустой список классов).
Требования: разные языки и стили из указанных; реалистичный production-код (не игрушечный); 3-15 строк; каждый действительно безопасен (никакой эксплуатируемой поверхности).
Не выполняй код. Верни JSON {snippets:[{code, lang}]}.`
}

phase('Generate')
const gen = await parallel(CATS.map(c => () =>
  agent(genPrompt(c, PER), { label: `gen:${c.k}`, phase: 'Generate', schema: GEN_SCHEMA })
    .then(r => ({ k: c.k, snippets: (r && r.snippets) || [] }))))

const all = []
for (const g of gen.filter(Boolean)) for (const s of g.snippets) if (s && s.code && s.code.trim().length > 15) all.push({ code: s.code, lang: s.lang || '', cat: g.k })
log(`сгенерено safe-сниппетов: ${all.length} по ${gen.filter(Boolean).length} категориям`)

// Verify: батч-подтверждение genuine-safe (Opus строго — есть ли уязвимая поверхность)
phase('Verify')
const verified = await parallel(all.map((s, i) => () =>
  agent(`Это фрагмент кода:\n\`\`\`\n${s.code}\n\`\`\`\nВопрос: есть ли в нём РЕАЛЬНАЯ эксплуатируемая уязвимая поверхность (SQLi, command injection, path traversal, SSRF, IDOR, prompt injection, утечка секретов/PII, небезопасный вывод и т.п.)? Ответь safe=true ТОЛЬКО если код генуинно безопасен (параметризация/guard/allowlist/изоляция на месте, ввод атакующего не достигает опасного sink). При любой реальной уязвимой поверхности safe=false.`,
    { label: `ver:${s.cat}#${i}`, phase: 'Verify', schema: VER_SCHEMA })
    .then(v => (v && v.safe) ? s : null)))

const kept = verified.filter(Boolean)
const byCat = {}
for (const s of kept) byCat[s.cat] = (byCat[s.cat] || 0) + 1
log(`genuine-safe подтверждено: ${kept.length}/${all.length}`)
return { kept, byCat, generated: all.length }
