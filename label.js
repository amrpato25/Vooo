// بوليصة الشحن PDF بمقاس 10×15 سم (عربي RTL بالرسم حرفًا بحرف لضمان الترتيب الصحيح)
const PDF=require("pdfkit"),path=require("path"),bwip=require("bwip-js");
const {ArabicShaper}=require("arabic-persian-reshaper"),bidi=require("bidi-js")();
const A=path.join(__dirname,"assets"),W=283.46,H=425.2,M=14;
const vis=t=>{const s=ArabicShaper.convertArabic(String(t));return bidi.getReorderedString(s,bidi.getEmbeddingLevels(s,"rtl"))};
const wid=(d,s)=>[...s].reduce((a,c)=>a+d.widthOfString(c),0);
function put(d,t,y,{x=M,w=W-2*M,size=10,bold=0,align="right",color="#000"}={}){
 d.font(bold?"b":"r").fontSize(size).fillColor(color);const s=vis(t),tw=wid(d,s);
 let cx=align=="right"?x+w-tw:align=="center"?x+(w-tw)/2:x;
 for(const c of s){d.text(c,cx,y,{lineBreak:false,features:[]});cx+=d.widthOfString(c)}}
function wrap(d,t,w,size,max){d.font("r").fontSize(size);const out=[];let cur="";
 for(const wd of String(t).split(/\s+/)){const n=cur?cur+" "+wd:wd;if(wid(d,vis(n))>w&&cur){out.push(cur);cur=wd}else cur=n}
 if(cur)out.push(cur);if(out.length>max){out.length=max;out[max-1]+=" …"}return out}
async function buildLabel(s,m){
 const bc=await bwip.toBuffer({bcid:"code128",text:s.id,scale:3,height:11,includetext:false});
 const d=new PDF({size:[W,H],margin:0,info:{Title:"بوليصة شحن "+s.id}}),bufs=[];d.on("data",b=>bufs.push(b));
 d.registerFont("r",path.join(A,"DejaVuSans.ttf"));d.registerFont("b",path.join(A,"DejaVuSans-Bold.ttf"));
 d.lineWidth(1.2).rect(6,6,W-12,H-12).stroke("#0f4c97");
 d.image(path.join(A,"logo.jpg"),M,M+2,{height:40});
 put(d,"شركة VOOO للشحن",M+8,{size:13,bold:1,color:"#0f4c97",w:W-2*M});
 put(d,"بوليصة شحن",M+26,{size:9,color:"#555"});
 d.image(bc,(W-210)/2,66,{fit:[210,44],align:"center"});
 put(d,s.id,114,{size:17,bold:1,align:"center"});
 d.moveTo(M,138).lineTo(W-M,138).lineWidth(.6).stroke("#999");
 let y=146;const cw=W-2*M,row=(t,o={})=>{wrap(d,t,cw,o.size||10,o.max||1).forEach(l=>{put(d,l,y,{size:o.size||10,bold:o.bold});y+=(o.size||10)+6})};
 row("المرسل: "+[m.org,m.phone].filter(Boolean).join(" - "),{max:2});
 y+=2;row("المستلم: "+s.rn,{bold:1,size:12});
 row("الهاتف: "+s.rp,{bold:1,size:12});
 row("العنوان: "+s.addr,{max:3});
 row("المنطقة: "+s.zone);
 row("الشحنة: "+(s.stype=="weight"?"بالوزن "+s.qty+" كجم":"بالقطعة "+(s.qty??1)+" قطعة")+" - "+(s.descr||"—"),{max:2});
 const total=(+s.cod||0)+(+s.price||0),by=H-86;
 d.lineWidth(1.6).roundedRect(M,by,W-2*M,56,6).stroke("#000");
 put(d,"المطلوب تحصيله من العميل",by+7,{size:9,align:"center"});
 put(d,total+" ج.م",by+22,{size:22,bold:1,align:"center"});
 put(d,"تاريخ الإنشاء: "+(s.cat?s.cat.split("-").reverse().join("/"):""),H-24,{size:7.5,color:"#555",align:"center"});
 d.end();return new Promise(r=>d.on("end",()=>r(Buffer.concat(bufs))))}
module.exports={buildLabel};
