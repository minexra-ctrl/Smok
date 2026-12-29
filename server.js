const express=require('express'),fs=require('fs'),path=require('path');
const app=express();
app.use(express.json({limit:'2mb'}));
app.use(express.static(path.join(__dirname,'public')));
app.get('/health',(req,res)=>res.json({ok:true}));

const DATA=path.join(__dirname,'data.json');
const PORT=process.env.PORT||3000;
const ADMIN_PASS=()=>process.env.ADMIN_PASSWORD||'change-this-password';

const defaultProducts=[
  {id:1,name:'Dota — смородиновый скитлс',description:'Демонстрационная карточка — замените фактическими сведениями.',price:1200,category:'fruit',badge:'ХИТ',image:'',active:true},
  {id:2,name:'Pink Lab — клубничный микс',description:'Демонстрационная карточка — замените фактическими сведениями.',price:1300,category:'mix',badge:'',image:'',active:true},
  {id:3,name:'Blue Ice — свежий микс',description:'Демонстрационная карточка — замените фактическими сведениями.',price:1400,category:'cool',badge:'NEW',image:'',active:true}
];
const defaultSettings={storeName:'SMOK TIXVIN',telegram:''};

function read(){
  try{
    const d=JSON.parse(fs.readFileSync(DATA,'utf8'));
    return {products:Array.isArray(d.products)?d.products:defaultProducts,settings:{...defaultSettings,...(d.settings||{})}};
  }catch{
    return {products:defaultProducts,settings:defaultSettings};
  }
}
function write(d){fs.writeFileSync(DATA,JSON.stringify(d,null,2));}

app.get('/api/products',(req,res)=>{
  const d=read();
  res.json(d.products.filter(p=>p.active!==false));
});
app.get('/api/settings',(req,res)=>{
  const s=read().settings;
  res.json({storeName:s.storeName,telegram:s.telegram});
});

function auth(req,res,next){
  const token=req.headers.authorization||'';
  if(token!=='Bearer '+ADMIN_PASS()){
    return res.status(401).json({error:'Неверный пароль'});
  }
  next();
}

app.post('/api/admin/login',(req,res)=>{
  if((req.body.password||'')===ADMIN_PASS())res.json({ok:true});
  else res.status(401).json({error:'Неверный пароль'});
});

app.get('/api/admin/products',auth,(req,res)=>res.json(read().products));

app.post('/api/admin/products',auth,(req,res)=>{
  const d=read(),p=req.body||{};
  if(!p.name||!p.description||!Number.isFinite(Number(p.price))){
    return res.status(400).json({error:'Заполните название, описание и цену'});
  }
  const item={
    id:Date.now(),
    name:String(p.name).trim(),
    description:String(p.description).trim(),
    price:Number(p.price),
    category:['fruit','cool','mix'].includes(p.category)?p.category:'mix',
    badge:String(p.badge||'').trim(),
    image:String(p.image||'').trim(),
    active:p.active!==false
  };
  d.products.unshift(item);
  write(d);
  res.json(item);
});

app.put('/api/admin/products/:id',auth,(req,res)=>{
  const d=read();
  const idx=d.products.findIndex(p=>String(p.id)===String(req.params.id));
  if(idx<0)return res.status(404).json({error:'Товар не найден'});
  const old=d.products[idx],b=req.body||{};
  d.products[idx]={
    ...old,
    ...b,
    id:old.id,
    price:b.price!==undefined?Number(b.price):old.price,
    active:b.active!==undefined?!!b.active:old.active
  };
  write(d);
  res.json(d.products[idx]);
});

app.delete('/api/admin/products/:id',auth,(req,res)=>{
  const d=read();
  d.products=d.products.filter(p=>String(p.id)!==String(req.params.id));
  write(d);
  res.json({ok:true});
});

app.put('/api/admin/settings',auth,(req,res)=>{
  const d=read(),b=req.body||{};
  d.settings={
    storeName:String(b.storeName||d.settings.storeName||'SMOK TIXVIN').trim(),
    telegram:String(b.telegram||'').trim().replace(/^@/,'')
  };
  write(d);
  res.json(d.settings);
});

app.get('/api/admin/export',auth,(req,res)=>res.json(read()));

app.post('/api/admin/import',auth,(req,res)=>{
  const b=req.body||{};
  if(!Array.isArray(b.products))return res.status(400).json({error:'В файле нет массива products'});
  const products=b.products.map((p,i)=>({
    id:p.id||Date.now()+i,
    name:String(p.name||'Без названия'),
    description:String(p.description||''),
    price:Number(p.price)||0,
    category:['fruit','cool','mix'].includes(p.category)?p.category:'mix',
    badge:String(p.badge||''),
    image:String(p.image||''),
    active:p.active!==false
  }));
  const settings={...defaultSettings,...(b.settings||{})};
  write({products,settings});
  res.json({ok:true,count:products.length});
});

app.listen(PORT,()=>console.log('SMOK TIXVIN running on port '+PORT));
