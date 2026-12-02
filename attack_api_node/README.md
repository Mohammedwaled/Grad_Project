# ATT&CK TAXII API (Node.js)

بيسحب MITRE ATT&CK من **TAXII 2.1** الرسمي (`https://attack-taxii.mitre.org/api/v21/`)، ولو فشل بيروح تلقائي لنسخة STIX الرسمية على GitHub. الداتا بتتكاش في `data/` فالسيرفر بيقوم بالداتا فوراً حتى لو النت قطع. محتاج Node 18+.

## تشغيل (Windows PowerShell)
```powershell
cd C:\Users\mohamed\Downloads\attack_api_node
npm install
npm start
```
السيرفر بيرد فوراً على `http://localhost:8000`. أول مرة الـ sync بيشتغل في الخلفية، تابعه من `/status` (`sync.state`: `syncing` → `idle`).
إعدادات اختيارية: انسخ `.env.example` لـ `.env` وشغّل `node --env-file=.env src/server.js` (Node 20.6+).

## تجربة
```powershell
curl.exe -X POST "http://localhost:8000/sync?source=taxii"
curl.exe http://localhost:8000/status
curl.exe -X POST http://localhost:8000/label -H "Content-Type: application/json" --data-raw '{"attack_id":"T1110.001"}'
```
`/status` → `source` = `taxii` يعني اشتغل من MITRE مباشرة، `github` يعني fallback، `cache(...)` يعني من الكاش.

## Endpoints
| Endpoint | الغرض |
|---|---|
| `GET /health`, `GET /status` | الحالة، المصدر، الأعداد، `unmapped_tactics`، حالة الـ sync |
| `POST /sync?source=auto\|taxii\|github` | تحديث الداتا (`X-API-Key` لو `API_KEY` متحدد). لو فشل الداتا القديمة بتفضل شغالة. `409` لو sync شغال |
| `GET /tactics` | التاكتيكس بترتيب الـ matrix + Kill Chain stage |
| `GET /techniques?tactic=&platform=&q=&subtechniques=&limit=&offset=` | بحث/فلترة |
| `GET /techniques/:id` | تفاصيل + groups + software + mitigations + subtechniques |
| `GET /groups`, `GET /groups/:id` | المجموعات |
| `GET /validate/:id` | `active / deprecated / revoked (+replaced_by) / unknown / malformed` |
| `POST /label` `{attack_id, tactic?}` | يرجّع `contract_fields`: `attack_tactic`, `attack_technique`, `kill_chain_stage` للـ Data Contract |
| `POST /label/batch` | لحد 1000 عنصر |
| `GET /killchain/mapping` | الـ mapping المستخدم |
| `GET /attack-types` | الـ 5 هجمات من `config/attack_types.json` متحقق منهم على الداتا الحية (gate G4) |

## لازم تراجعوه
1. `config/attack_types.json` **placeholder** — غيّروه بالـ 5 هجمات الحقيقية بتاعة C1.
2. `config/killchain.json` mapping من Tactic لـ Lockheed Kill Chain **اصطلاحي مش رسمي من MITRE** — اتفقوا عليه كفريق.
3. أي tactic جديد مالوش mapping بيظهر في `/status → unmapped_tactics`.

## تيستات
`npm test` (15 تيست، من غير إنترنت)

## Docker
`docker build -t attack-api . && docker run -p 8000:8000 -v ${PWD}/data:/srv/data attack-api`
