# file-scanner

أداة تفحص الملفات وتكشف برامج سرقة الحسابات (stealers) المتنكّرة كبرامج غش أو أدوات للألعاب، **بدون ما تشغّل الملف**.

A small static scanner that finds Discord-webhook / Telegram-bot stealers hidden in fake cheats and game tools, **without ever running the file**.

## وش تسوي

- تطلّع بصمة الملف (SHA256 و MD5) مع رابط VirusTotal جاهز.
- تعرف نوع البرنامج: EXE عادي، أو .NET، أو PyInstaller (Python)، أو مضغوط بـ UPX.
- تدوّر على **روابط Discord webhook** و**توكنات بوتات Telegram** في:
  - النص العادي ونصوص UTF-16
  - النصوص المخفية بـ base64
  - داخل ملفات PyInstaller المضغوطة
- تدوّر على كلمات تدل على السرقة، مثل مسار توكن Discord وكلمات مرور المتصفح والمحافظ الرقمية.
- لو لقت webhook، تعطيك أمر جاهز يحذفه، عشان المسروق ما يوصل للمخترق.

## الاستخدام

تحتاج Python 3.8 أو أحدث، وما تحتاج تثبّت أي مكتبة.

```powershell
py -3 scanner.py "C:\Users\you\Downloads\file.exe"
py -3 scanner.py "C:\Users\you\Downloads"
```

## النتيجة

| الحكم | المعنى |
|---|---|
| 🔴 `DANGER` | لقت webhook أو توكن Telegram، يعني الملف يرسل بيانات لأحد |
| 🟡 `SUSPICIOUS` | لقت 3 كلمات مشبوهة أو أكثر. **شيّك بنفسك**، لأن الكلمات العامة مثل `cookies` تطلع في برامج سليمة كثيرة |
| 🟢 `Nothing obvious found` | ما لقت شي واضح. **هذا مو ضمان إن الملف نظيف** |

## وش ما تقدر تسويه

- ما توقف البرامج وهي تشتغل. هي مو بديل لبرنامج الحماية.
- ما تكشف البرامج المشفّرة بقوة، مثل PyArmor أو obfuscators برامج .NET.
- ما تفك ملفات RAR أو ZIP. فك الضغط أول، **داخل VM**، وبعدها افحص.

## الاختبار

```powershell
py -3 test_scanner.py
```

## License

MIT
