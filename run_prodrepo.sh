#!/bin/bash
# PRODUCTION-репо (реальные развёрнутые многопользовательские AI-продукты, НЕ cookbook/examples).
# Честный тест precision Экзекьютера: здесь нет отмазки «это же демо».
cd /root/RedTeam
export PATH=/root/RedTeam/.venv-train/bin:$PATH
mkdir -p prodrepo && cd prodrepo
for owner_repo in "Mintplex-Labs/anything-llm" "danny-avila/LibreChat" "langgenius/dify"; do
  name=$(echo "$owner_repo" | tr / _)
  [ -d "$name"* ] 2>/dev/null && { echo "SKIP $name (есть)"; continue; }
  echo "=== DL $owner_repo ==="
  curl -sL --max-time 180 "https://codeload.github.com/$owner_repo/tar.gz/HEAD" -o "$name.tgz" \
    && tar xzf "$name.tgz" 2>/dev/null && rm "$name.tgz" \
    && echo "OK $name ($(find "$name"* -type f 2>/dev/null | wc -l) files)" || echo "FAIL $name"
done
cd /root/RedTeam
echo "=== code-файлов в prodrepo ==="; find prodrepo -type f \( -name "*.py" -o -name "*.ts" -o -name "*.js" -o -name "*.tsx" -o -name "*.jsx" \) | wc -l
echo "=== SEMGREP custom-правила repo-wide ==="
semgrep scan --config tools/semgrep-rules/d5_sysprompt_leak.yaml --config tools/semgrep-rules/ainative_moat.yaml --config tools/semgrep-rules/d4b8c5.yaml \
  --json --quiet --no-git-ignore --timeout 30 --max-target-bytes 2000000 prodrepo/ > prodrepo_findings.json 2>prodrepo_err.log
python3 - <<'PY'
import json,collections
d=json.load(open("prodrepo_findings.json"))
res=d.get("results",[])
pairs={}
for r in res:
    cls=r.get("extra",{}).get("metadata",{}).get("class")
    if cls: pairs.setdefault((r["path"],cls),1)
byrule=collections.Counter(r["check_id"].split(".")[-1] for r in res)
print("ВСЕГО находок:",len(res)," уник (path,class):",len(pairs))
for rule,n in byrule.most_common(): print("  %-30s %d"%(rule,n))
PY
echo PRODREPO_DONE
