# VortexX Pro — Multi-Node High-Speed Windows Control Panel

پنل مدیریت اختصاصی ویندوز (Xray Core + Multi-Node ExitPool + CrimsonX Ultra-Speed Turbo + Let's Encrypt IP/Domain SSL) با نصب و آپدیت تمام‌اتوماتیک از گیت‌هاب.

---

## نصب تمام‌اتوماتیک روی VPS جدید ویندوز (فقط ۱ خط دستور)

PowerShell را روی VPS ویندوز (با دسترسی Administrator) باز کنید و دستور زیر را بزنید (به‌جای `USER/REPO` نام کاربری و اسم مخزن گیت‌هاب خودتان را بگذارید):

```powershell
$env:VORTEXX_REPO="USER/REPO"; irm https://raw.githubusercontent.com/USER/REPO/main/install.ps1 | iex
```

این دستور به‌صورت خودکار:
1. در صورت نبودن Node.js، آن را اتوماتیک نصب می‌کند.
2. آخرین نسخه پنل را از گیت‌هاب دانلود و در `C:\VortexX-Panel` نصب می‌کند.
3. شورتکات‌های `VortexX Pro Panel` و `VortexX Pro Menu` را روی دسکتاپ می‌سازد.
4. `start.bat` و ویزارد ستاپ را خودکار اجرا می‌کند (سؤال درباره یوزرنیم/پسورد، پورت، SSL، و فعال/غیرفعال بودن **کتگوری ربات تلگرام**).

---

## آپدیت امن پنل‌های قدیمی مشتریان از گیت‌هاب (بدون پریدن هیچ لینک ساب!)

برای آپدیت سرورهای ۵۰ مشتری قبلی **بدون از دست رفتن حتی یک `sub_id`، یوزر، حجم، SSL یا آدرس مخفی پنل** و با **خاموش بودن پیش‌فرض کتگوری ربات تلگرام**:

1. ابتدا پنجره در حال اجرای پنل قدیمی (`start.bat`) را ببندید.
2. یکی از دو روش زیر را اجرا کنید:

### روش اول: دستور ۱-خطی PowerShell (سریع‌ترین روش روی VPS)
```powershell
$env:VORTEXX_REPO="USER/REPO"; $env:VORTEXX_TG="off"; irm https://raw.githubusercontent.com/USER/REPO/main/update-github.ps1 | iex
```

### روش دوم: دبل‌کلیک روی `update.bat` (یا گزینه `11` در `menu.bat`)
- گزینه `[1] Auto-Update directly from GitHub` را بزنید (حتی بدون نصب بودن `git` روی VPS کار می‌کند!).
- پیش از هر تغییر، بکاپ کامل داخل `backups/pre-update-...` می‌گیرد، فقط فایل‌های کد را آپدیت می‌کند، تمام دیتابیس‌های `data/` و `instances/` را ایمن مهاجرت می‌دهد، کتگوری ربات تلگرام را **OFF** می‌گذارد و در پایان `0 subscriptions lost` را تایید می‌کند.

---

## تغییر وضعیت کتگوری ربات تلگرام (روشن / خاموش)
هر زمان خواستید برای یک مشتری خاص کتگوری ربات تلگرام را فعال یا مخفی کنید:
- فایل `menu.bat` را باز کرده و گزینه **`[10] Toggle Telegram Bot Category`** را بزنید.

---

## انتشار (Push) روی گیت‌هاب + بالا آوردن پنل روی GitHub Pages با دامنه شخصی
روی فایل `publish-to-github.bat` دبل‌کلیک کنید:
- **۲ روش احراز هویت دارد:** `[1]` توکن گیت‌هاب (PAT — بدون ذخیره توکن در `.git/config` + فعال‌سازی خودکار GitHub Pages و دامنه شخصی) و `[2]` یوزرنیم/پسورد یا ورود مرورگری.
- خروجی استاتیک UI پنل را داخل پوشه `docs/` (به‌همراه `CNAME` برای دامنه شخصی شما) می‌سازد و روی GitHub Pages منتشر می‌کند.
- برای ساخت کانفیگ از روی دامنه شخصی GitHub Pages (مثلاً `https://panel.yourdomain.com`):
  1. روی VPS ویندوز خود، `menu.bat` ← گزینه **`[12] Allow GitHub Pages / Custom Domain`** را بزنید و `https://panel.yourdomain.com` را وارد کنید.
  2. دامنه شخصی خود را با رکورد `CNAME` به `USERNAME.github.io` متصل کنید.
  3. وارد `https://panel.yourdomain.com` شوید، آدرس HTTPS پنل VPS و یوزرنیم/پسورد را بزنید و مستقیم کانفیگ و مشتری بسازید!

---

*Built by MrYousefian*
