
// server.js — SocialPro Two-File ULTRA (JSON storage, zero env, iPad-friendly UI)
// Start: npm install && npm start → http://localhost:4000

import fs from 'fs';
import path from 'path';
import http from 'http';
import crypto from 'crypto';
import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import multer from 'multer';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { Server as IOServer } from 'socket.io';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

// CONFIG
const PORT = 4000;
const JWT_SECRET = 'ULTRA_JSON_STORAGE_SECRET_CHANGE_IF_YOU_WANT';
const DATA_FILE = path.join(__dirname, 'data.json');
const UPLOAD_DIR = path.join(__dirname, 'uploads');

const app = express();
const server = http.createServer(app);
const io = new IOServer(server, { cors: { origin: '*', credentials: true } });
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '15mb' }));
app.use(cookieParser());
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);
app.use('/uploads', express.static(UPLOAD_DIR));

const blank = () => ({ users: [], posts: [], media: [], comments: [], likes: [], follows: [], blocks: [], saved: [], threads: [], participants: [], messages: [], notifications: [], reports: [] });
function readDB(){ try{return JSON.parse(fs.readFileSync(DATA_FILE,'utf8'));}catch{return blank();} }
let DB = readDB();
async function saveDB(){ const tmp=DATA_FILE+'.tmp'; await fs.promises.writeFile(tmp, JSON.stringify(DB,null,2)); await fs.promises.rename(tmp, DATA_FILE); }

const uid = (n=16)=>crypto.randomBytes(n).toString('hex');
const sign = (sub)=>jwt.sign({sub}, JWT_SECRET, {expiresIn:'7d'});
const now = ()=>new Date().toISOString();
const auth=(req,res,next)=>{ const t=req.cookies?.access||(req.headers.authorization?.split(' ')[1]); if(!t) return res.status(401).json({error:'unauthorized'}); try{ req.userId=jwt.verify(t, JWT_SECRET).sub; next(); } catch { return res.status(401).json({error:'invalid token'});} };
const storage = multer.diskStorage({ destination:(_,__,cb)=>cb(null,UPLOAD_DIR), filename:(_,f,cb)=>cb(null,uid()+path.extname(f.originalname||'')) });
const upload = multer({ storage });
const userPublic = u => { if(!u) return null; const { passwordHash, ...rest } = u; return rest; };
const isBlocked = (a,b)=> DB.blocks.some(x=> (x.blockerId===a&&x.blockedId===b)||(x.blockerId===b&&x.blockedId===a));
const canSeePost = (viewerId,p)=>{ if(!p) return false; if(!p.expiresAt || new Date(p.expiresAt)>new Date()){ if(p.visibility==='PUBLIC') return true; if(p.visibility==='PRIVATE') return viewerId===p.authorId; if(p.visibility==='FOLLOWERS') return DB.follows.some(f=>f.followerId===viewerId&&f.followeeId===p.authorId&&f.status==='ACCEPTED')||viewerId===p.authorId; } return false; };

// Auth
app.post('/auth/register', async (req,res)=>{
  const { handle, name, email, password, birthdate } = req.body;
  if(!handle||!name||!password) return res.status(400).json({error:'missing'});
  if(DB.users.some(u=>u.handle===handle || (email&&u.email===email))) return res.status(400).json({error:'exists'});
  const id=uid(); const hash=await bcrypt.hash(password,10);
  const isMinor = birthdate ? (new Date().getFullYear() - new Date(birthdate).getFullYear() < 16) : false;
  const user = { id, handle, name, email:email||null, passwordHash:hash, bio:'', avatarUrl:null, bannerUrl:null, isPrivate:isMinor?1:0, isMinor:isMinor?1:0, locale:'fr', createdAt:now() };
  DB.users.push(user); await saveDB();
  res.cookie('access', sign(id), { httpOnly:true, sameSite:'lax' });
  res.json({ user: userPublic(user) });
});
app.post('/auth/login', async (req,res)=>{
  const { email, password } = req.body;
  const u = DB.users.find(x=>x.email===email);
  if(!u) return res.status(401).json({error:'invalid'});
  if(!await bcrypt.compare(password,u.passwordHash)) return res.status(401).json({error:'invalid'});
  res.cookie('access', sign(u.id), { httpOnly:true, sameSite:'lax' });
  res.json({ user: userPublic(u) });
});
app.post('/auth/logout', (req,res)=>{ res.clearCookie('access'); res.json({ok:true}); });

// Users
app.get('/users/@/:handle', (req,res)=> res.json(userPublic(DB.users.find(x=>x.handle===req.params.handle))));
app.patch('/users/me', auth, async (req,res)=>{
  const u = DB.users.find(x=>x.id===req.userId); if(!u) return res.status(404).json({error:'not found'});
  const { name, bio, isPrivate, avatarUrl, bannerUrl, locale } = req.body;
  if(name!==undefined)u.name=name; if(bio!==undefined)u.bio=bio; if(isPrivate!==undefined)u.isPrivate=isPrivate?1:0; if(avatarUrl!==undefined)u.avatarUrl=avatarUrl; if(bannerUrl!==undefined)u.bannerUrl=bannerUrl; if(locale!==undefined)u.locale=locale;
  u.updatedAt=now(); await saveDB(); res.json(userPublic(u));
});
app.get('/users/search', (req,res)=>{
  const q=String(req.query.q||'').toLowerCase();
  res.json(DB.users.filter(u=>u.handle.toLowerCase().includes(q)||(u.name||'').toLowerCase().includes(q)).slice(0,30).map(userPublic));
});

// Follows/Blocks
app.post('/follows/request', auth, async (req,res)=>{ const { followeeId } = req.body; if(isBlocked(req.userId,followeeId)) return res.status(403).json({error:'blocked'}); const ex=DB.follows.find(f=>f.followerId===req.userId&&f.followeeId===followeeId); if(ex) ex.status='PENDING'; else DB.follows.push({followerId:req.userId,followeeId,status:'PENDING',createdAt:now()}); await saveDB(); res.json({ok:true}); });
app.post('/follows/accept', auth, async (req,res)=>{ const { followerId } = req.body; const f=DB.follows.find(x=>x.followerId===followerId&&x.followeeId===req.userId); if(f) f.status='ACCEPTED'; await saveDB(); res.json({ok:true}); });
app.post('/follows/remove', auth, async (req,res)=>{ const { otherId } = req.body; DB.follows=DB.follows.filter(x=>!((x.followerId===req.userId&&x.followeeId===otherId)||(x.followerId===otherId&&x.followeeId===req.userId))); await saveDB(); res.json({ok:true}); });
app.post('/blocks', auth, async (req,res)=>{ const { blockedId } = req.body; const ex=DB.blocks.find(b=>b.blockerId===req.userId&&b.blockedId===blockedId); if(!ex) DB.blocks.push({blockerId:req.userId,blockedId,createdAt:now()}); await saveDB(); res.json({ok:true}); });
app.delete('/blocks', auth, async (req,res)=>{ const { blockedId } = req.body; DB.blocks=DB.blocks.filter(b=>!(b.blockerId===req.userId&&b.blockedId===blockedId)); await saveDB(); res.json({ok:true}); });

// Posts / Feed
app.post('/posts', auth, async (req,res)=>{ const { text='', type='TEXT', visibility='PUBLIC', media=[], isStory=false } = req.body; const id=uid(); const expiresAt=isStory?new Date(Date.now()+24*3600*1000).toISOString():null; const p={id,authorId:req.userId,type,text,visibility,createdAt:now(),editedAt:null,expiresAt}; DB.posts.unshift(p); for(const m of(media||[])){ DB.media.push({id:uid(),postId:id,url:m.url,width:m.width||null,height:m.height||null,duration:m.duration||null,altText:m.altText||null,mime:m.mime||null}); } await saveDB(); const author=userPublic(DB.users.find(u=>u.id===req.userId)); const mediaRows=DB.media.filter(m=>m.postId===id); res.json({...p,author,media:mediaRows}); });
app.get('/posts/feed', auth, (req,res)=>{ const out=[]; for(const p of DB.posts){ if(!canSeePost(req.userId,p)) continue; const author=DB.users.find(u=>u.id===p.authorId); if(!author||isBlocked(req.userId,author.id)) continue; const media=DB.media.filter(m=>m.postId===p.id); const likes=DB.likes.filter(l=>l.postId===p.id); out.push({...p,author:userPublic(author),media,likes}); if(out.length>=100) break;} res.json(out); });
app.post('/posts/:id/like', auth, async (req,res)=>{ const ex=DB.likes.find(l=>l.userId===req.userId&&l.postId===req.params.id); if(!ex) DB.likes.push({userId:req.userId,postId:req.params.id,createdAt:now()}); await saveDB(); res.json({ok:true}); });
app.delete('/posts/:id/like', auth, async (req,res)=>{ DB.likes=DB.likes.filter(l=>!(l.userId===req.userId&&l.postId===req.params.id)); await saveDB(); res.json({ok:true}); });

// Comments
app.post('/comments/:postId', auth, async (req,res)=>{ const { text, parentId } = req.body; const id=uid(); DB.comments.push({id,postId:req.params.postId,authorId:req.userId,parentId:parentId||null,text,createdAt:now()}); await saveDB(); res.json({id,postId:req.params.postId,authorId:req.userId,text,parentId:parentId||null}); });
app.get('/comments/:postId', (req,res)=>{ res.json(DB.comments.filter(c=>c.postId===req.params.postId).map(c=>({...c,author:userPublic(DB.users.find(u=>u.id===c.authorId))}))); });

// Saved
app.post('/saved', auth, async (req,res)=>{ const { postId, collection } = req.body; const ex=DB.saved.find(s=>s.userId===req.userId&&s.postId===postId); if(!ex) DB.saved.push({id:uid(),userId:req.userId,postId,collection:collection||null,createdAt:now()}); else ex.collection = collection||ex.collection; await saveDB(); res.json({ok:true}); });
app.delete('/saved', auth, async (req,res)=>{ const { postId } = req.body; DB.saved=DB.saved.filter(s=>!(s.userId===req.userId&&s.postId===postId)); await saveDB(); res.json({ok:true}); });
app.get('/saved/me', auth, (req,res)=>{ const items=DB.saved.filter(s=>s.userId===req.userId).sort((a,b)=> new Date(b.createdAt)-new Date(a.createdAt)).map(s=>{ const p=DB.posts.find(p=>p.id===s.postId); const u=p?DB.users.find(x=>x.id===p.authorId):null; return {...s,text:p?.text||'',type:p?.type||'TEXT',handle:u?.handle||'unknown',name:u?.name||''}; }); res.json(items); });

// Reports
app.post('/reports', auth, async (req,res)=>{ const { targetType, targetId, reason } = req.body; DB.reports.unshift({id:uid(),reporterId:req.userId,targetType,targetId,reason,status:'open',createdAt:now()}); await saveDB(); res.json({ok:true}); });
app.get('/reports', auth, (req,res)=> res.json(DB.reports.slice(0,100)));

// Upload
app.post('/upload', auth, upload.single('file'), (req,res)=> res.json({ url: `/uploads/${req.file.filename}`, mime: req.file.mimetype }));

// Search
app.get('/search/global', (req,res)=>{ const q=String(req.query.q||'').toLowerCase(); const users=DB.users.filter(u=>u.handle.toLowerCase().includes(q)||(u.name||'').toLowerCase().includes(q)).slice(0,10).map(userPublic); const posts=DB.posts.filter(p=>(p.text||'').toLowerCase().includes(q)).slice(0,20).map(p=>{ const u=DB.users.find(x=>x.id===p.authorId); return { id:p.id,text:p.text,createdAt:p.createdAt,handle:u?.handle||'unknown',name:u?.name||'' }; }); res.json({ users, posts, hashtags: [] }); });

// Threads/Messages
app.post('/messages/thread', auth, async (req,res)=>{ const { userIds, isGroup=false } = req.body; const id=uid(); DB.threads.push({id,isGroup:isGroup?1:0,createdAt:now()}); const parts=Array.from(new Set([...(userIds||[]), req.userId])); for(const u of parts) DB.participants.push({threadId:id,userId:u,role:'member',lastReadAt:null}); await saveDB(); res.json({id,isGroup}); });
app.get('/messages/:threadId', auth, (req,res)=>{ const list=DB.messages.filter(m=>m.threadId===req.params.threadId).map(m=>({...m,sender:userPublic(DB.users.find(u=>u.id===m.senderId))})); res.json(list); });
app.post('/messages/:threadId', auth, async (req,res)=>{ const { text, mediaUrl } = req.body; const id=uid(); const msg={id,threadId:req.params.threadId,senderId:req.userId,text:text||'',mediaUrl:mediaUrl||null,createdAt:now()}; DB.messages.push(msg); await saveDB(); const full={...msg,sender:userPublic(DB.users.find(u=>u.id===req.userId))}; io.to(req.params.threadId).emit('message:new', full); res.json(full); });
io.on('connection', s=>{ s.on('thread:join', id=>s.join(id)); });

// Global chat for sidebar
app.get('/messages/global', (req,res)=>{ const list=DB.messages.filter(m=>m.threadId==='global').map(m=>({...m,sender:userPublic(DB.users.find(u=>u.id===m.senderId))})); res.json(list); });
app.post('/messages/global', auth, async (req,res)=>{ const id=uid(); const msg={id,threadId:'global',senderId:req.userId,text:req.body.text||'',mediaUrl:null,createdAt:now()}; DB.messages.push(msg); await saveDB(); const full={...msg,sender:userPublic(DB.users.find(u=>u.id===req.userId))}; io.emit('message:new', full); res.json(full); });

// SPA (basic, iPad-friendly)
app.get('/', (_,res)=>res.type('html').send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SocialPro JSON</title><body style="background:#111;color:#eee;font-family:sans-serif;padding:20px"><h1>SocialPro JSON</h1><p>Front minimal. Utilise l'API depuis l'iPad.</p></body>`));

// Seed
if(DB.users.length===0){ const pass=await bcrypt.hash('password123',10); const a={id:uid(),handle:'alice',name:'Alice',email:'alice@example.com',passwordHash:pass,createdAt:now()}; const b={id:uid(),handle:'bob',name:'Bob',email:'bob@example.com',passwordHash:pass,createdAt:now()}; DB.users.push(a,b); DB.posts.unshift({id:uid(),authorId:a.id,type:'TEXT',text:'Hello JSON store 👋',visibility:'PUBLIC',createdAt:now()}); await saveDB(); }

server.listen(PORT, ()=>console.log('JSON mode running on http://localhost:'+PORT));
