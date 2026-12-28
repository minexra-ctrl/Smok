const express=require('express'),fs=require('fs'),path=require('path');
const app=express();app.use(express.json({limit:'1mb'}));app.use(express.static(path.join(__dirname,'public')));
app.get('/health',(req,res)=>res.json({ok:true}));
const DATA=path.join(__dirname,'data.json'),PORT=process.env.PORT||3000;
const defaultProducts=[
{id:1,name:'Dota — смородиновый скитлс',description:'Демонстрационная карточка — замените фактическими сведениями.',price:400,category:'mix',badge:'МИКС',image:'',active:true},
{id:2,name:'Pink Lab — клубничный микс',description:'Демонстрационная карточка — замените фактическими сведениями.',price:400,category:'fruit',badge:'ХИТ',image:'',active:true},
{id:3,name:'Blue Ice — свежий микс',description:'Демонстрационная карточка — замените фактическими сведениями.',price:400,category:'cool',badge:'FRESH',image:'',active:true}
];
function read(){try{return JSON.parse(fs.readFileSync(DATA,'utf8'))}catch{return {products:defaultProducts,settings:{storeName:'SMOK TIXVIN',telegram:'your_shop'}}}}
function write(d){fs.writeFileSync(DATA,JSON.stringify(d,null,2))}
app.get('/api/products',(req,res)=>res.json(read().products.filter(p=>p.active)));
app.get('/api/settings',(req,res)=>res.json({storeName:read().settings.storeName,telegram:read().settings.telegram}));
function auth(req,res,next){let token=req.headers.authorization||'';if(token!==`Bearer ${process.env.ADMIN_PASSWORD||'change-this-password'}`)return res.status(401).json({error:'Неверный пароль администратора'});next()}
app.post('/api/admin/login',(req,res)=>{if(req.body.password===(process.env.ADMIN_PASSWORD||'change-this-password'))res.json({token:req.body.password});else res.status(401).json({error:'Пароль не подходит'})});
app.get('/api/admin/products',auth,(req,res)=>res.json(read().products));
app.post('/api/admin/products',auth,(req,res)=>{let d=read(),p=req.body;if(!p.name||!p.description||!Number.isFinite(+p.price)||+p.price<0)return res.status(400).json({error:'Заполните название, описание и корректную цену'});p={id:Date.now(),name:String(p.name),description:String(p.description),price:+p.price,category:p.category||'mix',badge:p.badge||'НОВИНКА',image:p.image||'',active:p.active!==false};d.products.push(p);write(d);res.json(p)});
app.put('/api/admin/products/:id',auth,(req,res)=>{let d=read(),i=d.products.findIndex(p=>p.id==req.params.id);if(i<0)return res.status(404).json({error:'Товар не найден'});d.products[i]={...d.products[i],...req.body,id:d.products[i].id};write(d);res.json(d.products[i])});
app.delete('/api/admin/products/:id',auth,(req,res)=>{let d=read();d.products=d.products.filter(p=>p.id!=req.params.id);write(d);res.json({ok:true})});
app.put('/api/admin/settings',auth,(req,res)=>{let d=read();d.settings={...d.settings,...req.body};write(d);res.json(d.settings)});
app.get('/api/admin/export',auth,(req,res)=>res.json(read()));
app.listen(PORT,()=>console.log('SMOK TIXVIN running on port '+PORT));