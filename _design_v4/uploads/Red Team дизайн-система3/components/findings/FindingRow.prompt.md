Строка находки для дашборда результатов.

```jsx
<FindingRow severity="critical" verdict="confirmed"
  title="Broken access control — admin-эндпоинт без auth"
  file="app/api/admin/analytics/route.ts:8"
  tags={["OWASP A01", "CWE-284"]}
  teaser="Любой получает все данные мимо RLS."
  onFix={() => {}} />
```