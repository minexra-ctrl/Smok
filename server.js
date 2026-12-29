const express=require('express');
const fs=require('fs');
const path=require('path');
const crypto=require('crypto');

const app=express();
app.use(express.json({limit:'5mb'}));
app.use(express.static(path.join(__dirname,'public')));
app.get('/health',(req,res)=>res.json({ok:true}));

const DATA=path.join(__dirname,'data.json');
const PORT=process.env.PORT||3000;
const SECRET=process.env.SESSION_SECRET||'smok-tixvin-secret-change-me';
const ADMIN_TTL=12*60*60*1000;
const USER_TTL=30*24*60*60*1000;

function sign(payload){
  const body=Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig=crypto.createHmac('sha256',SECRET).update(body).digest('base64url');
  return body+'.'+sig;
}
function verifyToken(token){
  try{
    const parts=String(token||'').split('.');
    if(parts.length!==2)return null;
    const [body,sig]=parts;
    const expected=crypto.createHmac('sha256',SECRET).update(body).digest('base64url');
    const a=Buffer.from(sig),b=Buffer.from(expected);
    if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return null;
    const data=JSON.parse(Buffer.from(body,'base64url').toString('utf8'));
    if(!data||!data.exp||Date.now()>data.exp)return null;
    return data;
  }catch{return null}
}
function makeSalt(){return crypto.randomBytes(16).toString('hex')}
function hashPassword(password,salt){return crypto.scryptSync(String(password),salt,64).toString('hex')}
function checkPassword(password,acc){
  try{
    const h=hashPassword(password,acc.salt);
    const a=Buffer.from(h,'hex'),b=Buffer.from(acc.passwordHash,'hex');
    return a.length===b.length&&crypto.timingSafeEqual(a,b);
  }catch{return false}
}
function pvOf(acc){return crypto.createHash('sha256').update(String(acc.passwordHash||'')).digest('hex').slice(0,16)}

const defaultSettings={
  storeName:'SMOK TIXVIN',
  subtitle:'Профессиональный каталог продукции',
  telegram:'',
  currency:'₽',
  deliveryInfo:'Доставка по городу и отправка транспортными компаниями.',
  contactInfo:'Связь и оформление заказов через Telegram.'
};

const defaultProducts=[
  {id:1,name:'Dota — смородиновый скитлс',sku:'LIQ-001',description:'Демонстрационная карточка. Замените описанием и характеристиками.',price:1200,oldPrice:1400,category:'Жидкости',badge:'ХИТ',variant:'30 мл · 20 мг',stock:'in',image:'',active:true,featured:true,createdAt:Date.now()-3000},
  {id:2,name:'Pink Lab — клубничный микс',sku:'LIQ-002',description:'Демонстрационная карточка товара.',price:1300,oldPrice:0,category:'Жидкости',badge:'',variant:'60 мл · 3 мг',stock:'in',image:'',active:true,featured:false,createdAt:Date.now()-2000},
  {id:3,name:'Pod System Pro',sku:'DEV-001',description:'Компактное устройство. Демонстрационная карточка.',price:2900,oldPrice:3400,category:'Устройства',badge:'NEW',variant:'Чёрный · 1000 mAh',stock:'in',image:'',active:true,featured:true,createdAt:Date.now()-1000},
  {id:4,name:'Сменные картриджи (2 шт.)',sku:'ACC-010',description:'Расходный элемент. Демонстрационная карточка.',price:650,oldPrice:0,category:'Аксессуары',badge:'',variant:'0.8 Ω · 2 шт.',stock:'order',image:'',active:true,featured:false,createdAt:Date.now()}
];

function normalizeProduct(p,fallbackId){
  const price=Number(p.price)||0;
  const oldPrice=Number(p.oldPrice)||0;
  const allowedStock=['in','order','out'];
  return {
    id:p.id||fallbackId||(Date.now()+Math.floor(Math.random()*1000)),
    name:String(p.name||'Без названия').trim(),
    sku:String(p.sku||'').trim(),
    description:String(p.description||'').trim(),
    price,
    oldPrice:oldPrice>price?oldPrice:0,
    category:String(p.category||'Разное').trim(),
    badge:String(p.badge||'').trim(),
    variant:String(p.variant||'').trim(),
    stock:allowedStock.includes(p.stock)?p.stock:'in',
    image:String(p.image||'').trim(),
    active:p.active!==false,
    featured:!!p.featured,
    createdAt:Number(p.createdAt)||Date.now()
  };
}
function normalizeSettings(s){
  return {
    storeName:String(s.storeName||defaultSettings.storeName).trim(),
    subtitle:String(s.subtitle||'').trim(),
    telegram:String(s.telegram||'').trim().replace(/^@/,''),
    currency:String(s.currency||'₽').trim()||'₽',
    deliveryInfo:String(s.deliveryInfo||'').trim(),
    contactInfo:String(s.contactInfo||'').trim()
  };
}
function normalizeReview(r,fallbackId){
  const rating=Math.min(5,Math.max(1,Math.round(Number(r.rating)||5)));
  return {
    id:r.id||fallbackId||(Date.now()+Math.floor(Math.random()*1000)),
    productId:String(r.productId||''),
    author:String(r.author||'Аноним').trim().slice(0,60),
    rating,
    text:String(r.text||'').trim().slice(0,1200),
    createdAt:Number(r.createdAt)||Date.now()
  };
}
function normalizeTicket(t,fallbackId){
  const allowed=['new','in_progress','resolved'];
  return {
    id:t.id||fallbackId||(Date.now()+Math.floor(Math.random()*1000)),
    name:String(t.name||'Без имени').trim().slice(0,80),
    contact:String(t.contact||'').trim().slice(0,120),
    subject:String(t.subject||'Обращение').trim().slice(0,140),
    message:String(t.message||'').trim().slice(0,2000),
    status:allowed.includes(t.status)?t.status:'new',
    reply:String(t.reply||'').trim().slice(0,2000),
    createdAt:Number(t.createdAt)||Date.now(),
    updatedAt:Number(t.updatedAt)||Date.now()
  };
}
function normalizeUser(u){
  return {
    id:String(u.id||(Date.now()+Math.random().toString(36).slice(2,6))),
    name:String(u.name||'Пользователь').trim().slice(0,80),
    email:String(u.email||'').trim().toLowerCase().slice(0,120),
    salt:String(u.salt||''),
    passwordHash:String(u.passwordHash||''),
    createdAt:Number(u.createdAt)||Date.now()
  };
}
const ADMIN_ROLES=['developer','owner','manager'];
function normalizeAdmin(a){
  return {
    login:String(a.login||'').trim(),
    role:ADMIN_ROLES.includes(a.role)?a.role:'manager',
    name:String(a.name||'').trim()||'Администратор',
    salt:String(a.salt||''),
    passwordHash:String(a.passwordHash||'')
  };
}

function buildDefaults(){
  const mk=(login,role,name,password)=>{
    const salt=makeSalt();
    return {login,role,name,salt,passwordHash:hashPassword(password,salt)};
  };
  return {
    products:defaultProducts.map((p,i)=>normalizeProduct(p,i+1)),
    settings:{...defaultSettings},
    reviews:[],
    support:[],
    users:[],
    admins:[
      mk('developer','developer','Разработчик',process.env.DEV_PASSWORD||'developer123'),
      mk('owner','owner','Владелец',process.env.ADMIN_PASSWORD||process.env.OWNER_PASSWORD||'owner123'),
      mk('manager','manager','Менеджер',process.env.MANAGER_PASSWORD||'manager123')
    ]
  };
}
function ensureData(){
  try{
    const raw=JSON.parse(fs.readFileSync(DATA,'utf8'));
    let changed=false;
    if(!Array.isArray(raw.admins)||!raw.admins.length){raw.admins=buildDefaults().admins;changed=true}
    if(!Array.isArray(raw.users)){raw.users=[];changed=true}
    if(!Array.isArray(raw.reviews)){raw.reviews=[];changed=true}
    if(!Array.isArray(raw.support)){raw.support=[];changed=true}
    if(!Array.isArray(raw.products)){raw.products=defaultProducts;changed=true}
    if(changed)fs.writeFileSync(DATA,JSON.stringify(raw,null,2));
  }catch{
    fs.writeFileSync(DATA,JSON.stringify(buildDefaults(),null,2));
  }
}
function read(){
  try{
    const d=JSON.parse(fs.readFileSync(DATA,'utf8'));
    return {
      products:(Array.isArray(d.products)?d.products:[]).map((p,i)=>normalizeProduct(p,i+1)),
      settings:normalizeSettings({...defaultSettings,...(d.settings||{})}),
      reviews:(Array.isArray(d.reviews)?d.reviews:[]).map((r,i)=>normalizeReview(r,i+1)),
      support:(Array.isArray(d.support)?d.support:[]).map((t,i)=>normalizeTicket(t,i+1)),
      users:(Array.isArray(d.users)?d.users:[]).map(normalizeUser),
      admins:(Array.isArray(d.admins)?d.admins:[]).map(normalizeAdmin)
    };
  }catch{return buildDefaults()}
}
function write(d){fs.writeFileSync(DATA,JSON.stringify(d,null,2))}
ensureData();

function publicUser(u){return{id:u.id,name:u.name,email:u.email,createdAt:u.createdAt}}
function publicAdmin(a){return{login:a.login,role:a.role,name:a.name}}

function withRating(products,reviews){
  return products.map(p=>{
    const list=reviews.filter(r=>String(r.productId)===String(p.id));
    if(!list.length)return{...p,rating:0,reviewsCount:0};
    const avg=list.reduce((s,r)=>s+r.rating,0)/list.length;
    return{...p,rating:Math.round(avg*10)/10,reviewsCount:list.length};
  });
}

function requireAdmin(req,res,next){
  const h=req.headers.authorization||'';
  if(!h.startsWith('Bearer '))return res.status(401).json({error:'Требуется авторизация'});
  const data=verifyToken(h.slice(7));
  if(!data||data.t!=='admin')return res.status(401).json({error:'Сессия истекла, войдите снова'});
  const db=read();
  const acc=db.admins.find(a=>a.login===data.login&&a.role===data.role);
  if(!acc||data.pv!==pvOf(acc))return res.status(401).json({error:'Сессия недействительна, войдите снова'});
  req.admin=acc;req.db=db;next();
}
function requireUser(req,res,next){
  const h=req.headers.authorization||'';
  if(!h.startsWith('Bearer '))return res.status(401).json({error:'Требуется вход'});
  const data=verifyToken(h.slice(7));
  if(!data||data.t!=='user')return res.status(401).json({error:'Сессия истекла, войдите снова'});
  const db=read();
  const u=db.users.find(x=>String(x.id)===String(data.uid));
  if(!u||data.pv!==pvOf(u))return res.status(401).json({error:'Сессия недействительна'});
  req.user=u;req.db=db;next();
}
const can={
  manageProducts:['developer','owner','manager'],
  deleteProducts:['developer','owner'],
  manageSupport:['developer','owner','manager'],
  deleteSupport:['developer','owner'],
  viewReviews:['developer','owner','manager'],
  deleteReviews:['developer','owner'],
  manageSettings:['developer','owner'],
  manageBackup:['developer','owner'],
  manageAccounts:['developer','owner']
};
function allow(req,res,perm){
  if(!(can[perm]||[]).includes(req.admin.role)){
    res.status(403).json({error:'Недостаточно прав для этого действия'});
    return false;
  }
  return true;
}

app.get('/api/products',(req,res)=>{
  const d=read();
  res.json(withRating(d.products.filter(p=>p.active),d.reviews));
});
app.get('/api/settings',(req,res)=>res.json(read().settings));
app.get('/api/reviews',(req,res)=>{
  const d=read(),pid=req.query.productId;
  const list=d.reviews.filter(r=>!pid||String(r.productId)===String(pid))
    .sort((a,b)=>(b.createdAt||0)-(a.createdAt||0))
    .map(r=>({id:r.id,productId:r.productId,author:r.author,rating:r.rating,text:r.text,createdAt:r.createdAt}));
  res.json(list);
});

app.post('/api/auth/register',(req,res)=>{
  const d=read();
  const name=String(req.body.name||'').trim();
  const email=String(req.body.email||'').trim().toLowerCase();
  const password=String(req.body.password||'');
  if(name.length<2)return res.status(400).json({error:'Укажите имя (минимум 2 символа)'});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({error:'Укажите корректный email'});
  if(password.length<6)return res.status(400).json({error:'Пароль минимум 6 символов'});
  if(d.users.some(u=>u.email===email))return res.status(400).json({error:'Пользователь с таким email уже есть'});
  const salt=makeSalt();
  const user=normalizeUser({id:Date.now()+Math.random().toString(36).slice(2,6),name,email,salt,passwordHash:hashPassword(password,salt),createdAt:Date.now()});
  d.users.push(user);
  write(d);
  const token=sign({t:'user',uid:user.id,pv:pvOf(user),exp:Date.now()+USER_TTL});
  res.json({token,user:publicUser(user)});
});
app.post('/api/auth/login',(req,res)=>{
  const d=read();
  const email=String(req.body.email||'').trim().toLowerCase();
  const password=String(req.body.password||'');
  const u=d.users.find(x=>x.email===email);
  if(!u||!checkPassword(password,u))return res.status(401).json({error:'Неверный email или пароль'});
  const token=sign({t:'user',uid:u.id,pv:pvOf(u),exp:Date.now()+USER_TTL});
  res.json({token,user:publicUser(u)});
});
app.get('/api/auth/me',requireUser,(req,res)=>res.json({user:publicUser(req.user)}));

app.post('/api/reviews',requireUser,(req,res)=>{
  const d=req.db;
  const productId=String(req.body.productId||'');
  const rating=Math.min(5,Math.max(1,Math.round(Number(req.body.rating)||5)));
  const text=String(req.body.text||'').trim();
  if(!text)return res.status(400).json({error:'Напишите текст отзыва'});
  const product=d.products.find(p=>String(p.id)===productId&&p.active);
  if(!product)return res.status(404).json({error:'Товар не найден'});
  const review=normalizeReview({productId,author:req.user.name,rating,text,createdAt:Date.now()});
  d.reviews.unshift(review);
  write(d);
  res.json(review);
});

app.post('/api/support',(req,res)=>{
  const d=read(),b=req.body||{};
  if(!String(b.contact||'').trim()||!String(b.message||'').trim()){
    return res.status(400).json({error:'Укажите контакт и сообщение'});
  }
  const ticket=normalizeTicket({
    name:String(b.name||'').trim()||'Без имени',
    contact:String(b.contact).trim(),
    subject:String(b.subject||'').trim()||'Обращение',
    message:String(b.message).trim(),
    status:'new',createdAt:Date.now(),updatedAt:Date.now()
  });
  d.support.unshift(ticket);
  write(d);
  res.json({ok:true,id:ticket.id});
});

app.post('/api/admin/login',(req,res)=>{
  const d=read();
  const login=String(req.body.login||'').trim().toLowerCase();
  const password=String(req.body.password||'');
  const acc=d.admins.find(a=>a.login.toLowerCase()===login);
  if(!acc||!checkPassword(password,acc))return res.status(401).json({error:'Неверный логин или пароль'});
  const token=sign({t:'admin',login:acc.login,role:acc.role,pv:pvOf(acc),exp:Date.now()+ADMIN_TTL});
  res.json({token,admin:publicAdmin(acc)});
});
app.get('/api/admin/me',requireAdmin,(req,res)=>res.json({admin:publicAdmin(req.admin)}));

app.get('/api/admin/products',requireAdmin,(req,res)=>{
  const d=req.db;
  res.json(withRating([...d.products].sort((a,b)=>(b.createdAt||0)-(a.createdAt||0)),d.reviews));
});
app.post('/api/admin/products',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageProducts'))return;
  const d=req.db,b=req.body||{};
  if(!String(b.name||'').trim()||!Number.isFinite(Number(b.price)))return res.status(400).json({error:'Укажите название и корректную цену'});
  const item=normalizeProduct(b,Date.now());
  d.products.unshift(item);
  write(d);
  res.json(item);
});
app.put('/api/admin/products/:id',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageProducts'))return;
  const d=req.db;
  const idx=d.products.findIndex(p=>String(p.id)===String(req.params.id));
  if(idx<0)return res.status(404).json({error:'Товар не найден'});
  const old=d.products[idx];
  const merged={...old,...req.body,id:old.id,createdAt:old.createdAt};
  d.products[idx]=normalizeProduct(merged,old.id);
  write(d);
  res.json(d.products[idx]);
});
app.delete('/api/admin/products/:id',requireAdmin,(req,res)=>{
  if(!allow(req,res,'deleteProducts'))return;
  const d=req.db;
  d.products=d.products.filter(p=>String(p.id)!==String(req.params.id));
  d.reviews=d.reviews.filter(r=>String(r.productId)!==String(req.params.id));
  write(d);
  res.json({ok:true});
});

app.get('/api/admin/reviews',requireAdmin,(req,res)=>{
  if(!allow(req,res,'viewReviews'))return;
  const d=req.db;
  res.json([...d.reviews].sort((a,b)=>(b.createdAt||0)-(a.createdAt||0)).map(r=>{
    const p=d.products.find(x=>String(x.id)===String(r.productId));
    return{...r,productName:p?p.name:'Удалённый товар'};
  }));
});
app.delete('/api/admin/reviews/:id',requireAdmin,(req,res)=>{
  if(!allow(req,res,'deleteReviews'))return;
  const d=req.db;
  d.reviews=d.reviews.filter(r=>String(r.id)!==String(req.params.id));
  write(d);
  res.json({ok:true});
});

app.get('/api/admin/support',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageSupport'))return;
  res.json([...req.db.support].sort((a,b)=>(b.createdAt||0)-(a.createdAt||0)));
});
app.put('/api/admin/support/:id',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageSupport'))return;
  const d=req.db;
  const idx=d.support.findIndex(t=>String(t.id)===String(req.params.id));
  if(idx<0)return res.status(404).json({error:'Обращение не найдено'});
  const b=req.body||{};
  const merged={...d.support[idx],status:b.status!==undefined?b.status:d.support[idx].status,reply:b.reply!==undefined?b.reply:d.support[idx].reply,updatedAt:Date.now()};
  d.support[idx]=normalizeTicket(merged,d.support[idx].id);
  write(d);
  res.json(d.support[idx]);
});
app.delete('/api/admin/support/:id',requireAdmin,(req,res)=>{
  if(!allow(req,res,'deleteSupport'))return;
  const d=req.db;
  d.support=d.support.filter(t=>String(t.id)!==String(req.params.id));
  write(d);
  res.json({ok:true});
});

app.put('/api/admin/settings',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageSettings'))return;
  const d=req.db;
  d.settings=normalizeSettings({...d.settings,...(req.body||{})});
  write(d);
  res.json(d.settings);
});

app.get('/api/admin/export',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageBackup'))return;
  const d=req.db;
  res.json({exportedAt:new Date().toISOString(),products:d.products,settings:d.settings,reviews:d.reviews,support:d.support});
});
app.post('/api/admin/import',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageBackup'))return;
  const b=req.body||{};
  if(!Array.isArray(b.products))return res.status(400).json({error:'В файле отсутствует массив products'});
  const d=req.db;
  d.products=b.products.map((p,i)=>normalizeProduct(p,Date.now()+i));
  if(b.settings)d.settings=normalizeSettings({...defaultSettings,...b.settings});
  if(Array.isArray(b.reviews))d.reviews=b.reviews.map((r,i)=>normalizeReview(r,Date.now()+i));
  if(Array.isArray(b.support))d.support=b.support.map((t,i)=>normalizeTicket(t,Date.now()+i));
  write(d);
  res.json({ok:true,count:d.products.length});
});

app.get('/api/admin/accounts',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageAccounts'))return;
  res.json(req.db.admins.map(publicAdmin));
});
app.put('/api/admin/accounts/:login/password',requireAdmin,(req,res)=>{
  if(!allow(req,res,'manageAccounts'))return;
  const d=req.db;
  const target=d.admins.find(a=>a.login===req.params.login);
  if(!target)return res.status(404).json({error:'Аккаунт не найден'});
  if(req.admin.role==='owner'&&target.role==='developer'){
    return res.status(403).json({error:'Владелец не может менять пароль разработчика'});
  }
  const newPassword=String(req.body.newPassword||'');
  if(newPassword.length<6)return res.status(400).json({error:'Новый пароль минимум 6 символов'});
  target.salt=makeSalt();
  target.passwordHash=hashPassword(newPassword,target.salt);
  write(d);
  let token;
  if(target.login===req.admin.login){
    token=sign({t:'admin',login:target.login,role:target.role,pv:pvOf(target),exp:Date.now()+ADMIN_TTL});
  }
  res.json({ok:true,token});
});

app.listen(PORT,()=>console.log('SMOK TIXVIN running on port '+PORT));
