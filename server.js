require("dotenv").config();
const express=require("express"),Database=require("better-sqlite3"),bcrypt=require("bcryptjs"),jwt=require("jsonwebtoken"),nodemailer=require("nodemailer"),rateLimit=require("express-rate-limit"),crypto=require("crypto"),fs=require("fs"),path=require("path");
const DATA=process.env.DATA_DIR||path.join(__dirname,"data");fs.mkdirSync(DATA,{recursive:true});
const db=new Database(path.join(DATA,"vooo.db"));db.pragma("journal_mode=WAL");
db.exec(`create table if not exists users(id integer primary key autoincrement,role text not null,name text,email text unique not null,pw text not null,phone text,phone2 text,org text,addr text,perms text default '[]');
create table if not exists ships(n integer primary key autoincrement,id text unique,mid integer,rn text,rp text,addr text,zone text,w real,cod real,courier integer,price real,status text,ctoken text,hist text);
create table if not exists resets(email text primary key,code text,exp integer,tries integer default 0);`);

const ZONES={"القاهرة والجيزة":40,"الإسكندرية":50,"الدلتا":55,"القناة وسيناء":65,"الصعيد":70,"المدن الحدودية":90},EXTRA=8;
const ST=["تم الإنشاء","في المخزن","مع المندوب","بانتظار تأكيد العميل","العميل أكّد الاستلام","في الطريق للعميل","تم التسليم للعميل","مرتجع"];
const PERMS=["dash","ships","assign","merchants","finance","staff"];
const DEF={coordinator:["dash","ships","assign","merchants"],accountant:["dash","finance"],courier:["ships"]};
const CT={[ST[0]]:[ST[2]],[ST[1]]:[ST[2]],[ST[2]]:[ST[3]],[ST[4]]:[ST[5]],[ST[5]]:[ST[6],ST[7]]}; // انتقالات المندوب المسموحة
const SECRET=process.env.JWT_SECRET||(()=>{const f=path.join(DATA,"jwt.secret");if(!fs.existsSync(f))fs.writeFileSync(f,crypto.randomBytes(32).toString("hex"));return fs.readFileSync(f,"utf8")})();
const EMAIL=/^\S+@\S+\.\S+$/;

if(!db.prepare("select 1 from users where role='admin'").get()){
 const e=process.env.ADMIN_EMAIL||"admin@vooo.com",p=process.env.ADMIN_PASSWORD||crypto.randomBytes(6).toString("hex");
 db.prepare("insert into users(role,name,email,pw) values('admin','المدير العام',?,?)").run(e,bcrypt.hashSync(p,10));
 console.log(`>> تم إنشاء حساب المدير: ${e} / ${p}`)}

const tr=process.env.SMTP_HOST?nodemailer.createTransport({host:process.env.SMTP_HOST,port:+process.env.SMTP_PORT||587,secure:process.env.SMTP_PORT=="465",auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS}}):null;
const mailer=async(to,subject,text)=>{
 if(process.env.BREVO_API_KEY){const r=await fetch("https://api.brevo.com/v3/smtp/email",{method:"POST",headers:{"api-key":process.env.BREVO_API_KEY,"content-type":"application/json"},body:JSON.stringify({sender:{email:process.env.MAIL_FROM_EMAIL,name:"VOOO Shipping"},to:[{email:to}],subject,textContent:text})});if(!r.ok)throw new Error("brevo "+r.status+" "+await r.text());return}
 if(!tr){console.log(`[MAIL → ${to}] ${subject}\n${text}`);return}
 await tr.sendMail({from:process.env.MAIL_FROM||process.env.SMTP_USER,to,subject,text})};

const parse=u=>u&&{...u,perms:JSON.parse(u.perms||"[]")};
const can=(u,k)=>u.role=="admin"||u.perms.includes(k);
const now=()=>new Date().toLocaleString("ar-EG",{dateStyle:"short",timeStyle:"short",timeZone:"Africa/Cairo"});
const price=(z,w)=>ZONES[z]+Math.max(0,Math.ceil(w)-1)*EXTRA;
const sign=u=>jwt.sign({id:u.id},SECRET,{expiresIn:"7d"});
const bad=(m,s=400)=>{const e=new Error(m);e.status=s;return e};
const wrap=fn=>(q,r)=>{try{fn(q,r)}catch(e){if(!e.status)console.error(e);r.status(e.status||500).json({error:e.status?e.message:"خطأ في الخادم"})}};
const str=(v,n=200)=>String(v??"").trim().slice(0,n);
const auth=(q,r,next)=>{try{const u=parse(db.prepare("select * from users where id=?").get(jwt.verify((q.headers.authorization||"").slice(7),SECRET).id));if(!u)throw 0;q.u=u;next()}catch(e){r.status(401).json({error:"سجّل الدخول من جديد."})}};

function shipsFor(u){
 const all=db.prepare("select * from ships order by n").all().map(s=>({...s,hist:JSON.parse(s.hist)}));
 const l=u.role=="merchant"?all.filter(s=>s.mid==u.id):u.role=="courier"?(can(u,"ships")?all.filter(s=>s.courier==u.id):[]):["dash","ships","finance","merchants"].some(k=>can(u,k))?all:[];
 return l.map(s=>{if(!(u.role=="courier"||can(u,"ships")))delete s.ctoken;return s})}
function usersFor(u){
 const all=db.prepare("select id,role,name,org,email,phone,phone2,addr,perms from users").all().map(parse),min=x=>({id:x.id,role:x.role,name:x.name,org:x.org});
 if(u.role=="merchant")return all.filter(x=>x.id==u.id||x.role=="courier").map(x=>x.id==u.id?x:min(x));
 if(u.role=="courier"){const ms=new Set(shipsFor(u).map(s=>s.mid));return all.filter(x=>x.id==u.id||ms.has(x.id)).map(x=>x.id==u.id?x:min(x))}
 return can(u,"merchants")||can(u,"staff")?all:all.map(min)}
function setStatus(id,st){const h=JSON.parse(db.prepare("select hist from ships where id=?").get(id).hist);h.push({s:st,t:now()});db.prepare("update ships set status=?,hist=? where id=?").run(st,JSON.stringify(h),id)}

const app=express();app.set("trust proxy",+process.env.TRUST_PROXY||1);app.use(express.json({limit:"100kb"}));
app.use(["/api/login","/api/register","/api/forgot","/api/reset"],rateLimit({windowMs:15*60*1000,max:40,standardHeaders:true,legacyHeaders:false}));

// ---- الدخول والتسجيل واستعادة كلمة المرور
app.post("/api/login",wrap((q,r)=>{const u=db.prepare("select * from users where email=?").get(str(q.body.email).toLowerCase());
 if(!u||!bcrypt.compareSync(String(q.body.pw||""),u.pw))throw bad("الإيميل أو كلمة المرور غير صحيحة.",401);r.json({token:sign(u)})}));
app.post("/api/register",wrap((q,r)=>{const b=q.body,e=str(b.email).toLowerCase();
 if(!str(b.name)||!str(b.phone)||!str(b.org)||!str(b.addr)||!EMAIL.test(e)||String(b.pw||"").length<8)throw bad("أكمل البيانات المطلوبة بإيميل صحيح وكلمة مرور 8 أحرف على الأقل.");
 if(db.prepare("select 1 from users where email=?").get(e))throw bad("هذا الإيميل مسجل بالفعل.");
 const id=db.prepare("insert into users(role,name,email,pw,phone,phone2,org,addr) values('merchant',?,?,?,?,?,?,?)").run(str(b.name),e,bcrypt.hashSync(String(b.pw),10),str(b.phone,30),str(b.phone2,30),str(b.org),str(b.addr)).lastInsertRowid;
 r.json({token:sign({id})})}));
app.post("/api/forgot",wrap((q,r)=>{const e=str(q.body.email).toLowerCase();
 if(db.prepare("select 1 from users where email=?").get(e)){const code=String(crypto.randomInt(1e5,1e6));
  db.prepare("insert or replace into resets values(?,?,?,0)").run(e,bcrypt.hashSync(code,8),Date.now()+15*6e4);
  mailer(e,"كود استعادة كلمة المرور - VOOO",`كود الاستعادة: ${code}\nصالح لمدة 15 دقيقة. لو ما طلبتش الاستعادة تجاهل الرسالة.`).catch(x=>console.error("mail:",x.message))}
 r.json({ok:1})}));
app.post("/api/reset",wrap((q,r)=>{const e=str(q.body.email).toLowerCase(),x=db.prepare("select * from resets where email=?").get(e);
 if(String(q.body.pw||"").length<8)throw bad("كلمة المرور 8 أحرف على الأقل.");
 if(!x||x.exp<Date.now()||x.tries>=5)throw bad("الكود غير صالح أو منتهي.");
 if(!bcrypt.compareSync(str(q.body.code),x.code)){db.prepare("update resets set tries=tries+1 where email=?").run(e);throw bad("الكود غير صحيح.")}
 db.prepare("update users set pw=? where email=?").run(bcrypt.hashSync(String(q.body.pw),10),e);db.prepare("delete from resets where email=?").run(e);r.json({ok:1})}));

// ---- الحالة العامة حسب صلاحيات المستخدم
app.get("/api/state",auth,wrap((q,r)=>{delete q.u.pw;r.json({me:q.u,users:usersFor(q.u),ships:shipsFor(q.u)})}));
app.put("/api/me",auth,wrap((q,r)=>{const b=q.body;if(q.u.role!="merchant")throw bad("غير مسموح",403);
 if(!str(b.name)||!str(b.phone)||!str(b.org))throw bad("الاسم والهاتف والمؤسسة مطلوبة.");
 db.prepare("update users set name=?,phone=?,phone2=?,org=?,addr=? where id=?").run(str(b.name),str(b.phone,30),str(b.phone2,30),str(b.org),str(b.addr),q.u.id);r.json({ok:1})}));

// ---- الشحنات
app.post("/api/ships",auth,wrap((q,r)=>{const u=q.u,b=q.body;
 if(!(u.role=="merchant"||(u.role!="courier"&&can(u,"ships"))))throw bad("غير مسموح",403);
 const mid=u.role=="merchant"?u.id:+b.mid;if(!db.prepare("select 1 from users where id=? and role='merchant'").get(mid))throw bad("اختر التاجر.");
 const rn=str(b.rn),rp=str(b.rp,30),ad=str(b.addr),w=+b.w,cod=+b.cod||0;
 if(!rn||!rp||!ad||!(w>0)||!ZONES[b.zone]||cod<0)throw bad("أكمل بيانات المستلم والمنطقة والوزن.");
 const n=db.prepare("select coalesce(max(n),0)+1 n from ships").get().n,id="EG"+(1000+n);
 db.prepare("insert into ships(n,id,mid,rn,rp,addr,zone,w,cod,price,status,ctoken,hist) values(?,?,?,?,?,?,?,?,?,?,?,?,?)").run(n,id,mid,rn,rp,ad,b.zone,w,cod,price(b.zone,w),ST[0],crypto.randomBytes(6).toString("hex"),JSON.stringify([{s:ST[0],t:now()}]));
 r.json({id})}));
app.post("/api/ships/:id/status",auth,wrap((q,r)=>{const u=q.u,s=db.prepare("select * from ships where id=?").get(q.params.id),st=q.body.status;
 if(!s||!ST.includes(st))throw bad("بيانات غير صحيحة.");
 const ok=u.role=="courier"?can(u,"ships")&&s.courier==u.id&&(CT[s.status]||[]).includes(st):u.role!="merchant"&&can(u,"ships");
 if(!ok)throw bad("غير مسموح",403);setStatus(s.id,st);r.json({ok:1})}));
app.post("/api/ships/:id/courier",auth,wrap((q,r)=>{if(!can(q.u,"assign"))throw bad("غير مسموح",403);const c=q.body.courier;
 if(c&&!db.prepare("select 1 from users where id=? and role='courier'").get(c))throw bad("مندوب غير موجود.");
 db.prepare("update ships set courier=? where id=?").run(c||null,q.params.id);r.json({ok:1})}));

// ---- الموظفون والصلاحيات
app.post("/api/staff",auth,wrap((q,r)=>{if(!can(q.u,"staff"))throw bad("غير مسموح",403);const b=q.body,e=str(b.email).toLowerCase();
 if(!DEF[b.role]||!str(b.name)||!EMAIL.test(e)||String(b.pw||"").length<8)throw bad("أكمل الاسم وإيميلًا صحيحًا وكلمة مرور 8 أحرف على الأقل.");
 if(db.prepare("select 1 from users where email=?").get(e))throw bad("هذا الإيميل مسجل بالفعل.");
 db.prepare("insert into users(role,name,email,pw,perms) values(?,?,?,?,?)").run(b.role,str(b.name),e,bcrypt.hashSync(String(b.pw),10),JSON.stringify(DEF[b.role]));r.json({ok:1})}));
app.put("/api/staff/:id/perms",auth,wrap((q,r)=>{if(!can(q.u,"staff"))throw bad("غير مسموح",403);
 const t=db.prepare("select role from users where id=?").get(q.params.id);if(!t||!DEF[t.role])throw bad("غير مسموح",403);
 db.prepare("update users set perms=? where id=?").run(JSON.stringify([].concat(q.body.perms||[]).filter(p=>PERMS.includes(p))),q.params.id);r.json({ok:1})}));
app.delete("/api/users/:id",auth,wrap((q,r)=>{if(!can(q.u,"staff"))throw bad("غير مسموح",403);
 const t=db.prepare("select id,role from users where id=?").get(q.params.id);if(!t||!DEF[t.role]||t.id==q.u.id)throw bad("غير مسموح",403);
 db.prepare("delete from users where id=?").run(t.id);r.json({ok:1})}));

// ---- عام: التتبع وتأكيد العميل (الرابط فيه كود سري لكل شحنة)
app.get("/api/track/:id",wrap((q,r)=>{const s=db.prepare("select id,status,hist from ships where id=?").get(q.params.id.toUpperCase());if(!s)throw bad("غير موجودة",404);r.json({...s,hist:JSON.parse(s.hist)})}));
const conf=q=>db.prepare("select s.id,s.rn,s.cod,s.status,u.org,(select name from users where id=s.courier) courier from ships s join users u on u.id=s.mid where s.id=? and s.ctoken=?").get(q.params.id.toUpperCase(),q.params.t)||(()=>{throw bad("الرابط غير صالح.",404)})();
app.get("/api/confirm/:id/:t",wrap((q,r)=>r.json(conf(q))));
app.post("/api/confirm/:id/:t",wrap((q,r)=>{const s=conf(q);if(s.status!=ST[3])throw bad("لا يمكن التأكيد الآن.");setStatus(s.id,ST[4]);r.json({ok:1})}));

app.use(express.static(path.join(__dirname,"public")));
app.listen(process.env.PORT||3000,()=>console.log("VOOO شغال على المنفذ "+(process.env.PORT||3000)));
