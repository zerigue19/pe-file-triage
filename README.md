# pe-file-triage

أداة فحص أولي ثابت (static triage) لملفات PE/EXE/DLL — تقرير عربي أو JSON.
المطوّر: **Zeraig Amine** · الإصدار 1.0.0 · ترخيص MIT · Python 3 (مكتبة قياسية فقط، بلا أي تبعيات)

> **السلامة أولاً:** الأداة لا تُشغّل الملف المستهدف أبداً، ولا تتصل بأي شبكة.
> تقرأ البنية فقط. الواردات اللافتة والإنتروبيا المرتفعة والـ overlay **مؤشرات
> للفحص اليدوي، لا حكم** بأن الملف خبيث؛ برامج شرعية كثيرة تستخدم الدوال نفسها.

## ما الذي تفعله؟

- بصمات **SHA256 / SHA1 / MD5** بالبث (streaming)، دون تحميل الملف كاملاً في الذاكرة.
- تحليل PE: النوع (EXE/DLL)، الصيغة (PE32/PE32+)، المعمارية (x86/x64/ARM64 وغيرها)،
  نقطة الدخول، قاعدة الصورة، النظام الفرعي، الطابع الزمني، وخصائص الحماية
  (ASLR/NX/CFG من DllCharacteristics).
- الأقسام: الاسم وRVA والأحجام و**إنتروبيا شانون** لكل قسم، مع تنبيه عند قسم مقطوع
  أو إنتروبيا مرتفعة (≥ 7.2).
- **Overlay**: حجم البيانات بعد نهاية الأقسام (باستثناء جدول الشهادات) وإزاحتها.
- **Authenticode**: وجود جدول الشهادات في data directories ونطاقه — وجوداً فقط،
  دون تحقق تشفيري من صحة التوقيع أو هوية الموقّع.
- المكتبات المستوردة ودوالها، مع إبراز **واردات لافتة** من قائمة معروفة
  (مثل `VirtualAllocEx` و`WriteProcessMemory` و`CreateRemoteThread` و
  `URLDownloadToFile` و`WinExec` و`ShellExecute` و`InternetOpen` و`CryptEncrypt`)
  مصنّفة بالعربية.
- حدود حماية: حد أقصى لحجم الملف (512 MiB افتراضياً)، وحدود لعدد الأقسام
  والمكتبات والدوال وطول السلاسل، ورسائل خطأ عربية واضحة. فشل ملف واحد
  لا يوقف فحص البقية.

## التشغيل

```text
python pe_file_triage.py app.exe
python pe_file_triage.py a.exe b.dll c.sys
python pe_file_triage.py --json app.exe
python pe_file_triage.py --json --out report.json app.exe
python pe_file_triage.py --out report.txt app.exe
python pe_file_triage.py --max-size-mb 1024 big-installer.exe
```

| الخيار | المعنى |
|---|---|
| `FILE ...` | ملف واحد أو أكثر |
| `--json` | إخراج JSON (كائن لملف واحد، قائمة لعدة ملفات) بدل التقرير النصي |
| `--out PATH` | كتابة التقرير إلى ملف بدل الطباعة |
| `--max-size-mb MB` | الحد الأقصى لحجم كل ملف (الافتراضي 512، الأقصى 4096) |
| `--version` / `--help` | الإصدار / المساعدة |

رمز الخروج: `0` إن حُلّلت كل الملفات كـ PE، و`1` إن فشل أي ملف
(غير موجود، أكبر من الحد، أو ليس PE — وتُعرض بصماته رغم ذلك متى أمكن).

على Windows: اسحب ملفاً أو أكثر وأفلته على `pe-file-triage.bat` فيُفحص
ويبقى التقرير ظاهراً حتى تضغط مفتاحاً. يحتاج Python 3 في PATH
(يُفضَّل مشغّل `py` إن وُجد).

## مثال حقيقي مجرّب

مخرجات فعلية على ملف PE تركيبي صغير بُني برمجياً في الاختبارات
(قسم `.rdata` واحد، استيراد من KERNEL32.dll، وoverlay بحجم 12 بايت):

```text
$ python pe_file_triage.py sample.exe
=== pe-file-triage 1.0.0 — فحص أولي ثابت لملفات PE ===
المطوّر: Zeraig Amine
ملاحظة: فحص ثابت فقط؛ لا يُشغَّل الملف المستهدف. المؤشرات اللافتة ليست حكماً بأن الملف خبيث.

الملف: sample.exe
الحجم: 1036 بايت (1.0 KiB)
SHA256: 288f74eef61d2b1172ce62bf9b8546d1f7f6858959c9a09370c467aae6fe8298
النوع: EXE | الصيغة: PE32+ | المعمارية: x64 (AMD64)
توقيع Authenticode: غير موجود (الملف غير موقّع)
Overlay: موجود، 12 بايت بدءاً من الإزاحة 1024
الأقسام (1):
  .rdata       0x00001000          512          512       1.27
المكتبات المستوردة (1 مكتبة، 3 دالة):
  KERNEL32.dll (3): VirtualAllocEx، CreateFileW، URLDownloadToFileW
واردات لافتة (2) — مؤشرات للفحص اليدوي، لا حكم:
  ! KERNEL32.dll -> VirtualAllocEx: تخصيص ذاكرة في عملية أخرى (حقن محتمل)
  ! KERNEL32.dll -> URLDownloadToFileW: تنزيل ملف من رابط
```

(مقتطف من المخرجات الكاملة؛ التقرير الكامل يضيف SHA1/MD5 ونقطة الدخول
والطابع الزمني وخصائص الحماية والتنبيهات.)

وملف غير PE يُرفض بوضوح مع بقاء بصماته ورمز خروج 1:

```text
$ python pe_file_triage.py pe_file_triage.py
النتيجة: تعذّر التحليل كملف PE — ليس ملف PE: لا توجد ترويسة MZ في البداية
```

## الاختبارات

```text
python -m unittest discover -s tests -v
```

15 اختباراً، كلها ناجحة عند التسليم. تبني الاختبارات ملفات PE تركيبية
برمجياً (MZ + PE + قسم + جدول استيراد حقيقي البنية) وتغطي: الإنتروبيا،
البصمات بقيم معروفة، EXE x64 وDLL ARM64 وPE32 x86، جدول شهادات مع
overlay، إنتروبيا مرتفعة، رفض غير-PE والمقطوع والفارغ، حد الحجم،
وCLI بالنص وJSON و`--out` ورموز الخروج. لا حاجة لأي ملف تنفيذي خارجي.

## حدود صريحة

- فحص ثابت للبنية فقط: لا تنفيذ، لا فك تغليف، لا تحليل سلوكي.
- Authenticode: وجود جدول الشهادات فقط؛ لا تحقق من صحة التوقيع أو سلسلة الثقة.
- الاستيرادات من جدول الاستيراد الثابت فقط؛ لا تُحلَّل الاستيرادات المؤجلة
  (delay-load) ولا الصادرات ولا الموارد ولا TLS (تظهر مداخلها في قائمة
  data directories في JSON فقط).
- قائمة الواردات اللافتة محدودة ومعروفة سلفاً؛ غيابها لا يعني أن الملف نظيف،
  ووجودها لا يعني أنه خبيث. الملفات المغلّفة قد تُظهر استيرادات قليلة جداً.
- الطابع الزمني في الترويسة قابل للتزوير ولا يُعتمد عليه وحده.

## بنية المشروع

```text
pe-file-triage/
├── pe_file_triage.py          # الأداة كاملة (CLI + محلّل PE)
├── pe-file-triage.bat         # سحب وإفلات على Windows
├── tests/
│   └── test_pe_file_triage.py # اختبارات unittest بملفات PE تركيبية
├── README.md
├── LICENSE                    # MIT — Zeraig Amine
└── .gitignore
```

---

## English summary

**pe-file-triage** by **Zeraig Amine** (MIT) is a static triage tool for
PE/EXE/DLL files, written in pure Python 3 (standard library only). It never
executes the target file and makes no network connections. It reports
streaming SHA256/SHA1/MD5 hashes; EXE/DLL type, PE32/PE32+ format and
architecture (x86/x64/ARM64/...); sections with per-section Shannon entropy;
overlay size; Authenticode certificate-table presence (presence only, no
cryptographic verification); imported libraries/functions with notable
imports flagged (indicators for manual review, not a verdict); and
ASLR/NX/CFG flags. Output is an Arabic text report or JSON
(`--json`, `--out PATH`, multiple files, `--max-size-mb`, default limit
512 MiB). On Windows, drag files onto `pe-file-triage.bat`.
Run tests with `python -m unittest discover -s tests -v` (15 tests,
synthetic PE files built programmatically).
