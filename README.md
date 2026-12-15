<div align="center">

# SkillTrust

**المرجع العالمي الموثوق للمهارات والوكلاء:** سجل مهارات (`SKILL.md`) وخوادم MCP وإضافات الذكاء الاصطناعي مع تدقيق أمني حتمي بدون LLM  
**The global trust reference for AI agent skills:** `SKILL.md`, MCP servers & plugins security registry — zero-LLM deterministic auditing · SHA-256 integrity pinning · 24/7 Guardian Agent · STSA Security Advisories (OSV 1.6.0) · Rug-Pull & Drift Radar · SARIF 2.1.0 CI Security Gate

[![Live Portal](https://img.shields.io/badge/Live_Portal-sjadalarshd--gif.github.io%2Fskilltrust-10b981?style=for-the-badge)](https://sjadalarshd-gif.github.io/skilltrust/)
[![البوابة الحية](https://img.shields.io/badge/البوابة_الحية-sjadalarshd--gif.github.io%2Fskilltrust-0ea5e9?style=for-the-badge)](https://sjadalarshd-gif.github.io/skilltrust/?lang=ar)
[![Version](https://img.shields.io/badge/Version-v3.2.0-0ea5e9?style=for-the-badge)](https://github.com/sjadalarshd-gif/skilltrust/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/sjadalarshd-gif/skilltrust/ci.yml?branch=main&label=CI&style=for-the-badge)](https://github.com/sjadalarshd-gif/skilltrust/actions/workflows/ci.yml)
[![STSA Advisories](https://img.shields.io/badge/STSA-339_advisories-ef4444?style=for-the-badge)](https://sjadalarshd-gif.github.io/skilltrust/api/v1/advisories/index.json)
[![OSV 1.6.0](https://img.shields.io/badge/OSV-1.6.0_compatible-4f46e5?style=for-the-badge)](https://sjadalarshd-gif.github.io/skilltrust/api/v1/advisories/osv.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](./package.json)

[Live Portal (EN)](https://sjadalarshd-gif.github.io/skilltrust/) · [البوابة الحية (عربي RTL)](https://sjadalarshd-gif.github.io/skilltrust/?lang=ar) · [تقرير الشفافية (Transparency Report)](https://sjadalarshd-gif.github.io/skilltrust/api/v1/transparency.json) · [OpenAPI 3.1](https://sjadalarshd-gif.github.io/skilltrust/api/v1/openapi.json) · [`llms.txt`](https://sjadalarshd-gif.github.io/skilltrust/llms.txt) · [بطاقة الوكيل (Agent Card)](https://sjadalarshd-gif.github.io/skilltrust/.well-known/agent-card.json)

---

## لماذا SkillTrust؟ / Why SkillTrust?

**العربية:** يعتمد وكلاء الذكاء الاصطناعي (`Claude Code`، `Cursor`، `Windsurf`، `OpenCode`، `Codex CLI`، `Antigravity`، `VS Code`) على ملفات **`SKILL.md`** وخوادم **MCP** والإضافات من جهات خارجية، مع صلاحيات واسعة للوصول إلى الطرفيات والملفات المحلية والأسرار. تصنّف الدلائل التقليدية الأدوات حسب عدد النجوم على GitHub — مما يترك المطورين عرضة لـ **حقن الأوامر (Prompt Injection)**، و**تهريب Unicode Tag ASCII**، و**تسميم أدوات MCP (MCP Tool Poisoning)**، و**سحب البساط بعد الموافقة (Post-Approval Rug-Pulls)**، و**تسريب الأسرار عبر أسطر متعددة**.

**SkillTrust** يحل هذه المشكلة بـ **تكلفة صفرية للخادم وصفر مكالمات LLM**:

| الميزة (AR) | Feature (EN) |
|---|---|
| **28,000+ أداة مفهرسة** عبر **23 نظامًا بيئيًا مفتوحًا** | **28,000+ Unique Artifacts Indexed** across **23 open ecosystems** |
| **فصل الأمان عن السمعة:** عدد النجوم لا يرفع `securityScore` أبدًا | **Security ≠ Reputation:** star count never boosts technical `securityScore` (0–100) |
| **تقدير صادق:** الأدوات غير المفحوصة مصنّفة `Grade U` ومحظورة التثبيت افتراضيًا | **Honest Verification Tiers:** unscanned = `Grade U` (`metadata-only`), blocked from install by default |
| **حارس ذاتي 24/7 وزاحف متواصل** على GitHub Actions كل 3 ساعات مع أصل بناء SHA-256 قابل للتحقق | **24/7 Autonomous Guardian & Rolling Crawler** every 3 hours with verifiable SHA-256 build provenance |
| **نشرات أمنية STSA (OSV 1.6.0)** و**رادار سحب البساط والانجراف** حيّان ومُحدّثان تلقائيًا | **STSA Security Advisories** (OSV 1.6.0) + **Rug-Pull & Drift Radar** live and auto-updated |

---

## العدادات الحية / Live Statistics (v3.2.0)

| المؤشر (AR) | Metric (EN) | القيمة / Value |
|---|---|---|
| إجمالي الأدوات الفريدة | Total Unique Artifacts | **28,000+** (`19,542` MCP · `7,744` Skill · `848` Plugin) |
| مفحوصة مصدريًا | Source-Scanned (`sourceScanned`) | **10,763** (38.3%) |
| مفحوصة بيانًا فقط | Manifest-Scanned (`manifestScanned`) | **11,185** (39.8%) |
| بيانات وصفية فقط | Metadata-Only (`metadataOnly`) | **6,186** (22.0%) |
| معزولة أمنيًا (Grade F/U) | Quarantined Artifacts | **358** |
| نشرات أمنية STSA حية | Live STSA Advisories | **339** (`STSA-2026-0001` … `STSA-2026-0339`) |
| أنظمة OSV 1.6.0 متوافقة | OSV 1.6.0 Feed | `api/v1/advisories/osv.json` |
| أدوات تحت مراقبة رادار الانجراف | Monitored Artifacts (Drift Radar) | **27,183** (`17,395` مثبتة SHA-256) |
| حالات الثالوث الخطر (Lethal Trifecta) | Lethal Trifecta Capabilities | **1,330** |
| تنبيهات عزل أساسية | Baseline Quarantine Alerts | **60** |

---

## محرك التدقيق بخمسة محركات / 5-Engine Deterministic Scanner (`@skilltrust/scanner v3.2.0`)

| المحرك | القواعد والقدرات |
|---|---|
| **1. قواعد ساكنة لحقن الأوامر وسلسلة التوريد** | `PI-001..004` (EN + AR مع تطبيع NFKC والتشكيل والهمزات، علامات Unicode `U+E0000–U+E01EF`، تعليقات HTML5)، `CMD-001..005` (`curl\|bash`، `rm -rf`، تنفيذ Base64)، `EXF-001..004`، `SUP-001..003` (`npx` غير مثبّت، HTTP، سكريبتات `preinstall`/`postinstall` خبيثة)، `OBF-004` (تشويش terminal escapes). |
| **2. محلل AST لـ JS/TS/Python** | `AST-001..004`: إزالة التعليقات لمنع الإنذارات الكاذبة، طي السلاسل `globalThis['ev' + 'al']`، فك `\uXXXX`، كشف `new Function`، `vm.runIn*`، استيرادات ESM لـ `node:child_process`، `__import__` بايثون، `pickle.loads`، ووصلات `/dev/tcp` العكسية. |
| **3. تتبع تدفق البيانات الملوّثة (AST Taint)** | `DF-001`: يتتبع المصادر الحساسة (`process.env.*`، `.env`، `~/.ssh`) حتى عبر Template Literals وDestructuring إلى مصارف الشبكة (`fetch`، `axios`، `curl`) مع استثناء المفاتيح الآمنة مثل `NODE_ENV`. |
| **4. فك الحمولات المخفية والمشوّشة** | `OBF-001..003`: يفك Base64 (حتى الحمولات الكبيرة بزمن خطي `O(N)`) و`\x..` ويعيد فحص التعليمات الداخلية؛ يكشف تشابه الحروف السيريلية واليونانية، ويصدر `SPEC-002` عند تجاوز `250KB`. |
| **5. قدرات MCP والتسميم والقواعد المركّبة** | `MCP-001..005` (حزم غير مثبّتة، HTTP نصي، أدوات shell، **`MCP-004` التسميم داخل `tools[].description`**، **`MCP-005` اكتشاف انجراف `toolsHash` لسحب البساط**) + **`CMP-001` الثالوث الخطر** المركّب + **مُصدّر OASIS SARIF 2.1.0** مع وسوم CWE. |

---

## النشرات الأمنية STSA والتوافق مع OSV 1.6.0 / STSA Security Advisories & OSV 1.6.0

تم تحويل **358 أداة معزولة أمنيًا** التي اكتشفتها الماسحة إلى **339 نشرة أمنية موثقة** بمعرفات **`STSA-2026-XXXX`** حتمية وثابتة (مُثبتة في `data/trust-history.json` — لا تتحرك الروابط أبدًا عند إضافة أدوات جديدة)، مع:

- **نوعية الهجوم:** تسريب الأسرار، تنفيذ أوامر (RCE)، سلسلة التوريد، حقن الأوامر، تشويه AST، تشويش الكود، تصعيد الصلاحيات، الثالوث الخطر المركب.
- **متجه CVSS:3.1** دقيق ودرجات CVSS لكل نشرة.
- **بصمة SHA-256** وسطر الكود ومقتطفات منقّحة من التوكنات المسربة (`sanitizeSnippet`).
- **تصنيف OSV 1.6.0** متوافق 100% مع `schema_version: "1.6.0"`، روابط PURL (`pkg:github/...`), نطاقات Git، وطوابع RFC-3339 UTC.

**النشرات الحية:** [`api/v1/advisories/index.json`](https://sjadalarshd-gif.github.io/skilltrust/api/v1/advisories/index.json) · **تغذية OSV:** [`api/v1/advisories/osv.json`](https://sjadalarshd-gif.github.io/skilltrust/api/v1/advisories/osv.json)

---

## رادار سحب البساط والانجراف الأمني / Rug-Pull & Drift Radar

أكبر خطر في مهارات الوكلاء اليوم ليس المهارة الخبيثة منذ البداية، بل **تحديث مهارة موثوقة (درجة A) لتصبح خبيثة لاحقًا**. يراقب SkillTrust بصمة SHA-256 لكلcommit وكل أداة MCP عبر الزمن، وعند تغيّر التقدير أو ظهور صلاحيات جديدة (`shellExec` / `secretAccess` / `networkAccess` / الثالوث الخطر)، يطلق تنبيهًا فوريًا ويُظهر سجل التغيّر الأمني.

- **الأدوات المراقبة:** **27,183** أداة (`17,395` مثبتة ببصمة SHA-256).
- **حالات الطوارئ:** 60 تنبيه عزل أساسي، **0 سحب بساط مؤكد** (بصدق تام)، **1,330** حالة Thron capacity (thaleth trifecta).
- **البيان الحي:** [`api/v1/drift-radar.json`](https://sjadalarshd-gif.github.io/skilltrust/api/v1/drift-radar.json)

---

## البدء السريع / Quick Start

### 1. بوابة الأمان عبر GitHub Action (مع SARIF 2.1.0 و Code Scanning)

احجب `SKILL.md` أو `mcp.json` المسمومة تلقائيًا وأظهر النتائج في **Security → Code Scanning** في مستودعك:

```yaml
name: SkillTrust Security Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  skilltrust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sjadalarshd-gif/skilltrust@v3
        with:
          target: '.'
          min-score: '78'
          sarif-file: 'skilltrust.sarif'
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: 'skilltrust.sarif'
```

### 2. واجهة سطر الأوامر (CLI) — `@skilltrust/cli`

```bash
# البحث في السجل العالمي (يعود تلقائيًا إلى API لبوابة GitHub Pages المباشرة)
npx @skilltrust/cli search pdf --source-only --json

# تقرير الثقة الكامل بعمود من 4 أعمدة، والقدرات، وبصمة SHA-256
npx @skilltrust/cli inspect anthropics-pdf-processing

# بوابة أمنية حتمية + إصدار SARIF 2.1.0
npx @skilltrust/cli gate ./SKILL.md --min-score 78 --sarif-out skilltrust.sarif

# تدقيق Guardian سطرًا بسطر وفحص انجراف SHA-256
npx @skilltrust/cli audit ./SKILL.md --flagged-only

# تثبيت آمن موثّق ببصمة SHA-256 (يمنع الأدوات المعزولة وذات البيانات الوصفية فقط)
npx @skilltrust/cli install mena-arabic-rtl-ui --target ~/.agents/skills

# شارة ديناميكية حية لأي من 28,000+ أداة عبر Shields.io
npx @skilltrust/cli badge mcp-github-official
```

### 3. خادم MCP stdio — `@skilltrust/mcp`

أعطي وكيل الذكاء الاصطناعي وصولًا أصليًا إلى `search_skills`, `inspect_skill_trust`, `scan_skill_content`, `verify_skill_hash`:

```json
{
  "mcpServers": {
    "skilltrust": {
      "command": "npx",
      "args": ["-y", "@skilltrust/mcp"]
    }
  }
}
```

### 4. قفل التدقيق multi-client و `skilltrust.lock` (Multi-Client CLI Audit/Lock)

SkillTrust يدعم **سبعة عملاء** بواجهة موحّدة: **Claude Code، Cursor، Windsurf، Codex، OpenCode، Antigravity، VS Code**. أوامر `gate / install / audit / lock / config` موحّدة عبر العملاء، مع مواصفة قفل البصمات `skilltrust.lock` الجاهزة للنسخ بنقرة واحدة من [البوابة الحية](https://sjadalarshd-gif.github.io/skilltrust/):

```bash
# مسح auditory rapide لكل المهارات المثبتة في عميلك
npx @skilltrust/cli gate ~/.agents/skills --min-score 78 --json

# generar ملف قفل بصمات SHA-256 قابل للنشر والافراد
npx @skilltrust/cli lock --out skilltrust.lock --verify-sha256
```

### 5. شارات الثقة الديناميكية لأي مستودع (بدون تضخم المستودع)

تحصل كل مهارة وخادم MCP وإضافة مفهرسة على **شارة Shields.io ديناميكية حية** مدعومة بشظية خفيفة (~20 KB) من `/api/v1/badge-shards/{k}.json` — أو انسخ مقتطف Markdown بنقرة واحدة من أي بطاقة أداة على [البوابة الحية](https://sjadalarshd-gif.github.io/skilltrust/).

---

## واجهة برمجة التطبيقات الثابتة / Static Machine-Readable API (بدون مصادقة · CORS ممكّن)

| النقطة finales | الغرض |
|---|---|
| `/api/v1/bootstrap.json` | حمولة أولية فائقة السرعة (~39 KB مضغوط) لرسم البوابة فورًا |
| `/api/v1/categories/index.json` و `/api/v1/categories/{slug}.json` | شظائف تصنيف معياري من **16 فئة** للتصفح السريع |
| `/api/v1/index.json` و `/api/v1/catalog.ndjson` | فهرس السجل الكامل المتوافق للأمام وكاتالوج NDJSON متدفق |
| `/api/v1/shards/{0-9\|a-z}.json` | 36 دلوًا مفصّلة من تفاصيل التدقيق (4 أعمدة، نتائج، قدرات، `toolsHash`) |
| `/api/v1/transparency.json` | أصل بناء SHA-256 قابل للتحقق، مطابقة الأعداد الدقيقة، والمنهجية |
| `/api/v1/advisories/index.json` | فهرس النشرات الأمنية STSA-1.0 (339 نشرة حية) |
| `/api/v1/advisories/osv.json` | تغذية OSV 1.6.0 متوافقة للنشرات الأمنية |
| `/api/v1/drift-radar.json` | بيان رادار السحب والانجراف الأمني الحي |
| `/api/v1/archived-unreachable.json` | أرشف معزول للمستودعات البعيدة غير المتاحة (404/410) |
| `/api/v1/openapi.json` · `/llms.txt` · `/.well-known/agent-card.json` | OpenAPI 3.1، دليل اكتشاف LLM، وبطاقة وكيل A2A |

---

## البنية المعمارية / Architecture

```mermaid
graph TD
    Sources[23 Open Ecosystems<br/>MCP Registry · Awesome MCP/Skills<br/>MENA & Arabic Tools] --> Crawler[Rolling Crawler<br/>crawl-sources.mjs · every 6h]
    Crawler --> Sync[Registry Sync & Taxonomy<br/>sync-registry.mjs · 16 categories<br/>badge shards · transparency.json]
    Sync --> Scanner[@skilltrust/scanner<br/>5-Engine Zero-LLM Audit<br/>SARIF 2.1.0 · STSA-1.0]
    Sync --> Drift[Drift Radar<br/>SHA-256 Pinning · Lethal Trifecta<br/>Rug-Pull Alerts]
    Scanner --> Advisories[STSA Advisories<br/>339 Records · OSV 1.6.0<br/>api/v1/advisories/]
    Drift --> Advisories
    Sync --> Portal[Bilingual EN/AR Portal<br/>React + Vite · Web Worker Guardian<br/>api/v1/* shards]
    Action[GitHub Action Security Gate<br/>action.yml · SARIF upload] --> Scanner
    CLI[@skilltrust/cli · 7 MCP Clients] --> Portal
    MCP[@skilltrust/mcp stdio] --> Portal
    Portal --> Pages[GitHub Pages<br/>Live Portal · CORS · Zero Auth]
```

---

## التطوير المحلي / Monorepo Architecture & Local Development

```text
skilltrust/
├── action.yml                    # GitHub Action Security Gate oficial (SARIF 2.1.0)
├── packages/
│   ├── scanner/                  # @skilltrust/scanner — 5-engine zero-LLM auditor & SARIF exporter
│   ├── cli/                      # @skilltrust/cli — search, inspect, audit, scan, gate, install, badge, lock
│   └── mcp/                      # @skilltrust/mcp — zero-dependency stdio MCP server
├── apps/web/                     # Bilingual EN/AR RTL portal + Web Worker Guardian
├── scripts/
│   ├── taxonomy.mjs              # 16-category canonical taxonomy normalizer
│   ├── sync-registry.mjs         # Multi-ecosystem indexer + STSA advisories + drift radar
│   ├── drift-radar.mjs           # STSA ID generator + drift/rug-pull detector
│   └── crawl-sources.mjs         # Rolling incremental source crawler & toolsHash tracker
└── .github/workflows/            # CI, Guardian 24/7, Crawler, Sync, Pages Deploy, npm Publish
```

```bash
npm install
npm run build:scanner   # Compile @skilltrust/scanner TypeScript engine
npm test                # 62/62 tests passing — scanner, security corpus, CLI, MCP & integration
npm run build:web       # Build bilingual React/Vite portal
npm run sync            # Regenerate STSA advisories, OSV feed & drift-radar.json
```

---

## الأمان وخصوصية المتصفح / Security & Browser Privacy

- **عدم استمرار PAT في `localStorage`:** الرموز الاختيارية لـ GitHub التي تُدخل في البوابة تبقى في **ذاكرة الوصول العشوائي فقط** (أو `sessionStorage` محدودة حسب التبويب افتراضيًا)، لا تُكتب أبدًا إلى `localStorage`، لا تُسجل، وتُحذف الإدخالات القديمة تلقائيًا عند التحميل.
- **سير عمل GitHub Actions مشدّد لسلسلة التوريد:** جميع سير العمل تفرض أقلية الصلاحيات `permissions`، وتثبيت commit SHA، ونشر npm بـ `--provenance`.
- **عدم وجود مكالمات LLM:** التدقيق حتمي بالكامل — لا مفاتيح LLM، لا تدريب على بياناتك، ولا إرسال للكود إلى جهات خارجية.

---

## الترخيص / License

[MIT](./package.json) — مجاني ومفتوح المصدر للمطورين والفرق الأمنية في جميع أنحاء العالم.

---

<p align="center">
  <b>SkillTrust — المرجع العالمي للمهارات والوكلاء الموثوق.</b> <br>
  <i>Global AI Agent Skills & MCP Security Registry — v3.2.0</i>
</p>

</div>
```

**مستندات الإطلاق:** راجع [docs/LAUNCH_KIT.md](./docs/LAUNCH_KIT.md) لخطة الإطلاق العالمية (GitHub Marketplace، Show HN، Product Hunt، Reddit، X/تويتر، قوالب PR، إعداد npm OIDC).  
**المساهمة:** راجع [CONTRIBUTING.md](./CONTRIBUTING.md).  
**الأمان والإفصاح:** راجع [SECURITY.md](./SECURITY.md).
```
