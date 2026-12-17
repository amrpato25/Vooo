require("dotenv").config();
const express=require("express"),Database=require("better-sqlite3"),bcrypt=require("bcryptjs"),jwt=require("jsonwebtoken"),nodemailer=require("nodemailer"),rl=require("express-rate-limit"),crypto=require("crypto"),fs=require("fs"),path=require("path");
const rateLimit=rl.rateLimit||rl;
const {buildLabel}=require("./label");
const DATA=process.env.DATA_DIR||path.join(__dirname,"data");fs.mkdirSync(DATA,{recursive:true});
const db=new Database(path.join(DATA,"vooo.db"));db.pragma("journal_mode=WAL");
db.exec(`create table if not exists users(id integer primary key autoincrement,role text not null,name text,email text unique not null,pw text not null,phone text,phone2 text,org text,addr text,perms text default '[]');
create table if not exists ships(n integer primary key autoincrement,id text unique,mid integer,rn text,rp text,addr text,zone text,w real,cod real,courier integer,price real,status text,ctoken text,hist text);
create table if not exists resets(email text primary key,code text,exp integer,tries integer default 0);
create table if not exists zones(id integer primary key autoincrement,name text unique not null,fee real not null);`);
{const have=db.prepare("pragma table_info(ships)").all().map(c=>c.name); // ترقية قواعد البيانات القديمة
 for(const [c,t] of [["qty","real"],["stype","text"],["descr","text"],["ccomm","real"],["paid_at","text"],["cust","text"],["cat","text"],["dat","text"]])if(!have.includes(c))db.exec(`alter table ships add column ${c} ${t}`)}

const today=()=>new Date().toLocaleDateString("sv-SE",{timeZone:"Africa/Cairo"});
const ST=["تم الإنشاء","في المخزن","مع المندوب","بانتظار تأكيد العميل","العميل أكّد الاستلام","في الطريق للعميل","تم التسليم للعميل","مرتجع","تأجيل من العميل","رفض العميل"];
db.prepare("update ships set cat=? where cat is null").run(today());db.prepare("update ships set dat=? where dat is null and status=?").run(today(),ST[6]);
const PERMS=["dash","ships","assign","fees","merchants","finance","staff","edit"];
const DEF={coordinator:["dash","ships","assign","merchants"],accountant:["dash","finance"],courier:["ships"]};
const CT={[ST[0]]:[ST[2]],[ST[1]]:[ST[2]],[ST[2]]:[ST[3]],[ST[4]]:[ST[5]],[ST[5]]:[ST[6],ST[7]],[ST[8]]:[ST[3],ST[5],ST[7]],[ST[9]]:[ST[7]]};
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
const sign=u=>jwt.sign({id:u.id},SECRET,{expiresIn:"7d"});
const bad=(m,s=400)=>{const e=new Error(m);e.status=s;return e};
const wrap=fn=>(q,r)=>{try{fn(q,r)}catch(e){if(!e.status)console.error(e);r.status(e.status||500).json({error:e.status?e.message:"خطأ في الخادم"})}};
const str=(v,n=200)=>String(v??"").trim().slice(0,n);
const need=(u,k)=>{if(!can(u,k))throw bad("غير مسموح",403)};
const auth=(q,r,next)=>{try{const u=parse(db.prepare("select * from users where id=?").get(jwt.verify((q.headers.authorization||"").slice(7),SECRET).id));if(!u)throw 0;q.u=u;next()}catch(e){r.status(401).json({error:"سجّل الدخول من جديد."})}};

function shipsFor(u){
 const all=db.prepare("select * from ships order by n").all().map(s=>({...s,hist:JSON.parse(s.hist),cust:s.cust?JSON.parse(s.cust):null}));
 const l=u.role=="merchant"?all.filter(s=>s.mid==u.id):u.role=="courier"?(can(u,"ships")?all.filter(s=>s.courier==u.id):[]):["dash","ships","finance","merchants"].some(k=>can(u,k))?all:[];
 return l.map(s=>{if(!(u.role=="courier"||can(u,"ships")))delete s.ctoken;
  if(u.role=="merchant")delete s.ccomm;
  if(u.role=="merchant"||u.role=="courier")s.hist=s.hist.filter(h=>!/^تحديد قيمة الشحن/.test(h.s));
  if(u.role=="courier"){s.total=(s.cod||0)+(s.price||0);s.priced=s.price!=null;delete s.cod;delete s.price}
  return s})}
function usersFor(u){
 const all=db.prepare("select id,role,name,org,email,phone,phone2,addr,perms from users").all().map(parse),min=x=>({id:x.id,role:x.role,name:x.name,org:x.org});
 if(u.role=="merchant")return all.filter(x=>x.id==u.id||x.role=="courier").map(x=>x.id==u.id?x:min(x));
 if(u.role=="courier"){const ms=new Set(shipsFor(u).map(s=>s.mid));return all.filter(x=>x.id==u.id||ms.has(x.id)).map(x=>x.id==u.id?x:min(x))}
 return can(u,"merchants")||can(u,"staff")||can(u,"edit")?all:all.map(min)}
function addHist(id,label){const h=JSON.parse(db.prepare("select hist from ships where id=?").get(id).hist);h.push({s:label,t:now()});db.prepare("update ships set hist=? where id=?").run(JSON.stringify(h),id)}
function setStatus(id,st,label,cust){addHist(id,label||st);db.prepare("update ships set status=?,cust=coalesce(?,cust),dat=? where id=?").run(st,cust?JSON.stringify(cust):null,st==ST[6]?today():null,id)}
function shipFields(b){const v={rn:str(b.rn),rp:str(b.rp,30),ad:str(b.addr),zone:str(b.zone),stype:b.stype=="weight"?"weight":"piece",qty:+b.qty,descr:str(b.descr,300),cod:+b.cod||0};
 if(!v.rn||!v.rp||!v.ad||!v.zone||!(v.qty>0)||!v.descr||v.cod<0)throw bad("أكمل بيانات المستلم والمنطقة والكمية ووصف الشحنة.");return v}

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
app.get("/api/state",auth,wrap((q,r)=>{delete q.u.pw;r.json({me:q.u,users:usersFor(q.u),ships:shipsFor(q.u),zones:db.prepare("select * from zones order by name").all()})}));
app.put("/api/me",auth,wrap((q,r)=>{const b=q.body;if(q.u.role!="merchant")throw bad("غير مسموح",403);
 if(!str(b.name)||!str(b.phone)||!str(b.org))throw bad("الاسم والهاتف والمؤسسة مطلوبة.");
 db.prepare("update users set name=?,phone=?,phone2=?,org=?,addr=? where id=?").run(str(b.name),str(b.phone,30),str(b.phone2,30),str(b.org),str(b.addr),q.u.id);r.json({ok:1})}));

// ---- المناطق (قيمة الشحن لكل منطقة)
const zoneIn=b=>{const n=str(b.name,80),f=+b.fee;if(!n||b.fee===""||!(f>=0)||f>1e6)throw bad("اكتب اسم المنطقة وقيمة الشحن.");return [n,f]};
app.post("/api/zones",auth,wrap((q,r)=>{need(q.u,"fees");const [n,f]=zoneIn(q.body);if(db.prepare("select 1 from zones where name=?").get(n))throw bad("المنطقة موجودة بالفعل.");db.prepare("insert into zones(name,fee) values(?,?)").run(n,f);r.json({ok:1})}));
app.put("/api/zones/:id",auth,wrap((q,r)=>{need(q.u,"fees");const [n,f]=zoneIn(q.body),z=db.prepare("select * from zones where id=?").get(q.params.id);if(!z)throw bad("غير موجودة",404);
 if(n!=z.name&&db.prepare("select 1 from zones where name=?").get(n))throw bad("المنطقة موجودة بالفعل.");
 db.prepare("update zones set name=?,fee=? where id=?").run(n,f,z.id);if(n!=z.name)db.prepare("update ships set zone=? where zone=?").run(n,z.name);r.json({ok:1})}));
app.delete("/api/zones/:id",auth,wrap((q,r)=>{need(q.u,"fees");db.prepare("delete from zones where id=?").run(q.params.id);r.json({ok:1})}));

// ---- الشحنات
app.post("/api/ships",auth,wrap((q,r)=>{const u=q.u;
 if(!(u.role=="merchant"||(u.role!="courier"&&can(u,"ships"))))throw bad("غير مسموح",403);
 const mid=u.role=="merchant"?u.id:+q.body.mid;if(!db.prepare("select 1 from users where id=? and role='merchant'").get(mid))throw bad("اختر التاجر.");
 const v=shipFields(q.body),z=db.prepare("select fee from zones where name=?").get(v.zone);if(!z)throw bad("اختر منطقة صحيحة.");
 const n=db.prepare("select coalesce(max(n),0)+1 n from ships").get().n,id="EG"+(1000+n);
 db.prepare("insert into ships(n,id,mid,rn,rp,addr,zone,stype,qty,w,descr,cod,price,status,ctoken,hist,cat) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)").run(n,id,mid,v.rn,v.rp,v.ad,v.zone,v.stype,v.qty,v.stype=="weight"?v.qty:null,v.descr,v.cod,z.fee,ST[0],crypto.randomBytes(6).toString("hex"),JSON.stringify([{s:ST[0],t:now()}]),today());
 r.json({id})}));
app.put("/api/ships/:id",auth,wrap((q,r)=>{need(q.u,"edit");const s=db.prepare("select id from ships where id=?").get(q.params.id);if(!s)throw bad("غير موجودة",404);const v=shipFields(q.body);
 db.prepare("update ships set rn=?,rp=?,addr=?,zone=?,stype=?,qty=?,w=?,descr=?,cod=? where id=?").run(v.rn,v.rp,v.ad,v.zone,v.stype,v.qty,v.stype=="weight"?v.qty:null,v.descr,v.cod,s.id);
 addHist(s.id,"تعديل بيانات الشحنة بواسطة الإدارة");r.json({ok:1})}));
app.delete("/api/ships/:id",auth,wrap((q,r)=>{need(q.u,"edit");db.prepare("delete from ships where id=?").run(q.params.id);r.json({ok:1})}));
app.post("/api/ships/:id/status",auth,wrap((q,r)=>{const u=q.u,s=db.prepare("select * from ships where id=?").get(q.params.id),st=q.body.status;
 if(!s||!ST.includes(st))throw bad("بيانات غير صحيحة.");
 const ok=u.role=="courier"?can(u,"ships")&&s.courier==u.id&&(CT[s.status]||[]).includes(st):u.role!="merchant"&&can(u,"ships");
 if(!ok)throw bad("غير مسموح",403);
 if(st==ST[3]&&s.price==null)throw bad("لم يتم تحديد قيمة الشحن بعد.");
 setStatus(s.id,st);r.json({ok:1})}));
app.post("/api/ships/:id/courier",auth,wrap((q,r)=>{need(q.u,"assign");const c=q.body.courier;
 if(c&&!db.prepare("select 1 from users where id=? and role='courier'").get(c))throw bad("مندوب غير موجود.");
 db.prepare("update ships set courier=? where id=?").run(c||null,q.params.id);r.json({ok:1})}));
app.post("/api/ships/:id/fee",auth,wrap((q,r)=>{need(q.u,"fees");const f=+q.body.fee,c=q.body.comm==null||q.body.comm===""?null:+q.body.comm;
 if(q.body.fee===""||!(f>=0)||f>1e6)throw bad("قيمة الشحن غير صحيحة.");
 if(c!=null&&(!(c>=0)||c>f))throw bad("عمولة المندوب لازم تكون أقل من أو تساوي قيمة الشحن.");
 if(!db.prepare("select 1 from ships where id=?").get(q.params.id))throw bad("غير موجودة",404);
 db.prepare("update ships set price=?,ccomm=? where id=?").run(f,c,q.params.id);addHist(q.params.id,"تحديد قيمة الشحن");r.json({ok:1})}));

// ---- الدفع للتجار
app.post("/api/ships/:id/pay",auth,wrap((q,r)=>{need(q.u,"finance");const s=db.prepare("select * from ships where id=?").get(q.params.id);
 if(!s||s.status!=ST[6])throw bad("الدفع للتاجر بعد تسليم الشحنة للعميل فقط.");
 db.prepare("update ships set paid_at=? where id=?").run(q.body.paid?now():null,s.id);addHist(s.id,q.body.paid?"تم دفع مستحقات التاجر":"إلغاء تسجيل الدفع للتاجر");r.json({ok:1})}));
app.post("/api/merchants/:id/payall",auth,wrap((q,r)=>{need(q.u,"finance");
 const l=db.prepare("select id from ships where mid=? and status=? and paid_at is null").all(q.params.id,ST[6]).filter(s=>!Array.isArray(q.body.ids)||q.body.ids.includes(s.id));
 db.transaction(()=>l.forEach(s=>{db.prepare("update ships set paid_at=? where id=?").run(now(),s.id);addHist(s.id,"تم دفع مستحقات التاجر")}))();r.json({n:l.length})}));

// ---- التجار: تعديل وحذف (للإدارة)
app.put("/api/merchants/:id",auth,wrap((q,r)=>{need(q.u,"edit");const b=q.body,e=str(b.email).toLowerCase(),m=db.prepare("select id from users where id=? and role='merchant'").get(q.params.id);
 if(!m||!str(b.name)||!str(b.phone)||!str(b.org)||!EMAIL.test(e))throw bad("أكمل الاسم والهاتف والمؤسسة وإيميلًا صحيحًا.");
 if(db.prepare("select 1 from users where email=? and id!=?").get(e,m.id))throw bad("هذا الإيميل مسجل بالفعل.");
 db.prepare("update users set name=?,email=?,phone=?,phone2=?,org=?,addr=? where id=?").run(str(b.name),e,str(b.phone,30),str(b.phone2,30),str(b.org),str(b.addr),m.id);r.json({ok:1})}));
app.delete("/api/merchants/:id",auth,wrap((q,r)=>{need(q.u,"edit");const m=db.prepare("select id from users where id=? and role='merchant'").get(q.params.id);if(!m)throw bad("غير موجود",404);
 db.transaction(()=>{db.prepare("delete from ships where mid=?").run(m.id);db.prepare("delete from users where id=?").run(m.id)})();r.json({ok:1})}));

// ---- الموظفون والصلاحيات
app.post("/api/staff",auth,wrap((q,r)=>{need(q.u,"staff");const b=q.body,e=str(b.email).toLowerCase();
 if(!DEF[b.role]||!str(b.name)||!EMAIL.test(e)||String(b.pw||"").length<8)throw bad("أكمل الاسم وإيميلًا صحيحًا وكلمة مرور 8 أحرف على الأقل.");
 if(db.prepare("select 1 from users where email=?").get(e))throw bad("هذا الإيميل مسجل بالفعل.");
 db.prepare("insert into users(role,name,email,pw,perms) values(?,?,?,?,?)").run(b.role,str(b.name),e,bcrypt.hashSync(String(b.pw),10),JSON.stringify(DEF[b.role]));r.json({ok:1})}));
app.put("/api/staff/:id/perms",auth,wrap((q,r)=>{need(q.u,"staff");
 const t=db.prepare("select role from users where id=?").get(q.params.id);if(!t||!DEF[t.role])throw bad("غير مسموح",403);
 db.prepare("update users set perms=? where id=?").run(JSON.stringify([].concat(q.body.perms||[]).filter(p=>PERMS.includes(p))),q.params.id);r.json({ok:1})}));
app.delete("/api/users/:id",auth,wrap((q,r)=>{need(q.u,"staff");
 const t=db.prepare("select id,role from users where id=?").get(q.params.id);if(!t||!DEF[t.role]||t.id==q.u.id)throw bad("غير مسموح",403);
 db.prepare("update ships set courier=null where courier=?").run(t.id);db.prepare("delete from users where id=?").run(t.id);r.json({ok:1})}));

// ---- عام: التتبع ورد العميل (الرابط فيه كود سري لكل شحنة)
app.get("/api/track/:id",wrap((q,r)=>{const s=db.prepare("select id,status,hist from ships where id=?").get(q.params.id.toUpperCase());if(!s)throw bad("غير موجودة",404);r.json({...s,hist:JSON.parse(s.hist)})}));
const conf=q=>db.prepare("select s.id,s.rn,s.cod,s.price,s.status,s.descr,s.stype,s.qty,s.cust,u.org,(select name from users where id=s.courier) courier from ships s join users u on u.id=s.mid where s.id=? and s.ctoken=?").get(q.params.id.toUpperCase(),q.params.t)||(()=>{throw bad("الرابط غير صالح.",404)})();
app.get("/api/confirm/:id/:t",wrap((q,r)=>{const s=conf(q);r.json({...s,cust:s.cust?JSON.parse(s.cust):null})}));
app.post("/api/confirm/:id/:t",wrap((q,r)=>{const s=conf(q),b=q.body,a=b.action;
 if(![ST[3],ST[8]].includes(s.status))throw bad("لا يمكن الرد على هذه الشحنة الآن.");
 const la=+b.lat,lo=+b.lng,ok=b.lat!=null&&b.lat!==""&&isFinite(la)&&isFinite(lo)&&Math.abs(la)<=90&&Math.abs(lo)<=180;
 const c={action:a,at:now(),place:str(b.place,300)};if(ok){c.lat=la;c.lng=lo}
 if(a=="reject"){c.reason=str(b.reason,300);if(!c.reason)throw bad("اكتب سبب الرفض.");setStatus(s.id,ST[9],"العميل رفض الشحنة: "+c.reason,c)}
 else if(a=="confirm"||a=="postpone"){
  if(!ok&&!c.place)throw bad("شارك موقعك أو اكتب العنوان.");
  if(a=="confirm")setStatus(s.id,ST[4],"العميل أكّد الاستلام"+(ok?" وأرسل الموقع":""),c);
  else{c.date=str(b.date,10);c.time=str(b.time,5);if(!/^\d{4}-\d{2}-\d{2}$/.test(c.date)||!/^\d{2}:\d{2}$/.test(c.time))throw bad("حدد تاريخ ووقت التأجيل.");
   setStatus(s.id,ST[8],`العميل طلب التأجيل إلى ${c.date} الساعة ${c.time}`,c)}}
 else throw bad("اختيار غير صحيح.");
 r.json({ok:1})}));

app.get("/api/ships/:id/label",auth,async(q,r)=>{try{const s=db.prepare("select * from ships where id=?").get(q.params.id),u=q.u;
 if(!s||!(u.role=="merchant"?s.mid==u.id:u.role!="courier"&&can(u,"ships")))throw bad("غير مسموح",403);
 const buf=await buildLabel(s,db.prepare("select name,org,phone from users where id=?").get(s.mid)||{});
 r.set({"Content-Type":"application/pdf","Content-Disposition":`inline; filename="${s.id}.pdf"`}).send(buf)}
 catch(e){if(!e.status)console.error(e);r.status(e.status||500).json({error:e.status?e.message:"تعذر إنشاء البوليصة"})}});

app.use(express.static(path.join(__dirname,"public")));
app.listen(process.env.PORT||3000,()=>console.log("VOOO شغال على المنفذ "+(process.env.PORT||3000)));
