# VOOO Shipping - ملفات السيرفر (وتشغيل على الجهاز)

حساب المدير الأول موجود في ملف `.env`:
- الإيميل: admin@vooo.com
- كلمة المرور: IT@357@it
(بيتم إنشاؤه أول تشغيل بس. لو غيرت الباسورد في `.env` بعد كده لازم تمسح مجلد `data` أو تغيرها من «نسيت كلمة المرور».)

## أ) تشغيل على جهازك
1. ثبّت Node.js (النسخة LTS) من nodejs.org.
2. Windows: دوس مرتين على `start.bat`. Mac/Linux: `./start.sh`.
3. هيفتح http://localhost:3000 (أول مرة بيحمّل المكتبات، استنى دقيقة).

## ب) رفع على سيرفر (VPS Ubuntu مثلًا)
1. وجّه دومين فرعي (مثال api.yourdomain.com) على IP السيرفر.
2. على السيرفر:
   ```
   curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash - && sudo apt install -y nodejs nginx
   sudo npm i -g pm2
   ```
3. ارفع مجلد vooo-server (بدون node_modules و data) مثلًا في `/opt/vooo`، ثم:
   ```
   cd /opt/vooo && npm install --omit=dev
   pm2 start server.js --name vooo && pm2 save && pm2 startup
   ```
4. انسخ `nginx.conf.example` إلى `/etc/nginx/sites-available/vooo` وغيّر الدومين، فعّله، ثم:
   ```
   sudo ln -s /etc/nginx/sites-available/vooo /etc/nginx/sites-enabled/ && sudo nginx -t && sudo systemctl reload nginx
   sudo apt install -y certbot python3-certbot-nginx && sudo certbot --nginx -d api.yourdomain.com
   ```
5. جرّب https://api.yourdomain.com (هتفتح الواجهة نفسها).

## ملاحظات
- النسخة الاحتياطية: ملف `data/vooo.db`.
- ملف `.env` فيه أسرار، ما ترفعوش على GitHub.
- ملفات Vercel (الواجهة بس) في الملف التاني `vooo-vercel.zip`، وبتشاور على دومين السيرفر ده.
