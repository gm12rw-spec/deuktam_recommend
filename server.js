const express = require("express");
const http = require("http");
const path = require("path");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const fs = require("fs");
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new Database(path.join(DATA_DIR, "deuktam.db"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nickname TEXT NOT NULL COLLATE NOCASE UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  product_name TEXT NOT NULL,
  price INTEGER,
  product_url TEXT NOT NULL,
  image_url TEXT,
  description TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id),
  content TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);
const sessionMiddleware = session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET || "change-this-secret-before-launch-please",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 1000*60*60*24*14 }
});
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(sessionMiddleware);
app.use(express.static(path.join(__dirname, "public")));
const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const clean = (v, max) => typeof v === "string" ? v.trim().slice(0,max) : "";
const currentUser = req => req.session.user ? { id:req.session.user.id, nickname:req.session.user.nickname } : null;
const requireAuth = (req,res,next) => currentUser(req) ? next() : res.status(401).json({error:"로그인이 필요해요."});

app.get("/api/me", (req,res) => res.json({ user: currentUser(req) }));
app.post("/api/register", authLimiter, async (req,res) => {
  const nickname = clean(req.body.nickname, 20);
  const password = typeof req.body.password === "string" ? req.body.password : "";
  if (!/^[가-힣a-zA-Z0-9_]{2,20}$/.test(nickname)) return res.status(400).json({error:"닉네임은 한글·영문·숫자·밑줄로 2~20자여야 해요."});
  if (password.length < 8 || password.length > 72) return res.status(400).json({error:"비밀번호는 8~72자로 설정해 주세요."});
  try {
    const hash = await bcrypt.hash(password, 12);
    const result = db.prepare("INSERT INTO users (nickname,password_hash) VALUES (?,?)").run(nickname,hash);
    req.session.user = { id:Number(result.lastInsertRowid), nickname };
    res.json({user:currentUser(req)});
  } catch(e) {
    if (String(e).includes("UNIQUE")) return res.status(409).json({error:"이미 사용 중인 닉네임이에요."});
    res.status(500).json({error:"회원가입 중 문제가 생겼어요."});
  }
});
app.post("/api/login", authLimiter, async (req,res) => {
  const nickname = clean(req.body.nickname,20);
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const user = db.prepare("SELECT * FROM users WHERE nickname = ?").get(nickname);
  if (!user || !(await bcrypt.compare(password,user.password_hash))) return res.status(401).json({error:"닉네임 또는 비밀번호를 확인해 주세요."});
  req.session.user = {id:user.id,nickname:user.nickname};
  res.json({user:currentUser(req)});
});
app.post("/api/logout", (req,res) => req.session.destroy(() => res.json({ok:true})));

const getPosts = () => db.prepare(`
SELECT p.id,p.product_name,p.price,p.product_url,p.image_url,p.description,p.created_at,
u.nickname AS author,u.id AS author_id,
(SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS comment_count
FROM posts p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC LIMIT 100
`).all();
app.get("/api/posts", (req,res) => res.json({posts:getPosts()}));
app.post("/api/posts", requireAuth, (req,res) => {
  const name=clean(req.body.productName,100), url=clean(req.body.productUrl,500);
  const description=clean(req.body.description,2000), image=clean(req.body.imageUrl,500);
  const price=req.body.price === "" || req.body.price == null ? null : Number(req.body.price);
  if (!name || !description || !url) return res.status(400).json({error:"제품명, 구매 사이트, 설명을 입력해 주세요."});
  try {
    const parsed=new URL(url);
    if (!["http:","https:"].includes(parsed.protocol)) throw new Error();
  } catch { return res.status(400).json({error:"올바른 제품 사이트 URL을 입력해 주세요."}); }
  if (image) { try { const u=new URL(image); if(!["http:","https:"].includes(u.protocol)) throw new Error(); } catch { return res.status(400).json({error:"사진 URL을 확인해 주세요."}); } }
  if (price !== null && (!Number.isFinite(price) || price < 0 || price > 1000000000)) return res.status(400).json({error:"가격을 확인해 주세요."});
  const result=db.prepare("INSERT INTO posts (user_id,product_name,price,product_url,image_url,description) VALUES (?,?,?,?,?,?)")
    .run(req.session.user.id,name,price,url,image||null,description);
  const post=db.prepare(`SELECT p.*,u.nickname AS author,u.id AS author_id,0 AS comment_count FROM posts p JOIN users u ON u.id=p.user_id WHERE p.id=?`).get(result.lastInsertRowid);
  io.emit("posts:changed");
  res.json({post});
});
app.delete("/api/posts/:id", requireAuth, (req,res) => {
  const post=db.prepare("SELECT * FROM posts WHERE id=?").get(Number(req.params.id));
  if(!post) return res.status(404).json({error:"게시물을 찾을 수 없어요."});
  if(post.user_id !== req.session.user.id) return res.status(403).json({error:"작성자만 삭제할 수 있어요."});
  db.prepare("DELETE FROM posts WHERE id=?").run(post.id);
  io.emit("posts:changed");
  res.json({ok:true});
});
app.get("/api/posts/:id/comments", (req,res) => {
  const comments=db.prepare(`SELECT c.id,c.content,c.created_at,u.nickname AS author,u.id AS author_id
  FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=? ORDER BY c.id ASC`).all(Number(req.params.id));
  res.json({comments});
});
app.post("/api/posts/:id/comments", requireAuth, (req,res) => {
  const postId=Number(req.params.id), content=clean(req.body.content,500);
  if(!db.prepare("SELECT id FROM posts WHERE id=?").get(postId)) return res.status(404).json({error:"게시물을 찾을 수 없어요."});
  if(!content) return res.status(400).json({error:"댓글 내용을 입력해 주세요."});
  const result=db.prepare("INSERT INTO comments (post_id,user_id,content) VALUES (?,?,?)").run(postId,req.session.user.id,content);
  const comment=db.prepare(`SELECT c.id,c.content,c.created_at,u.nickname AS author,u.id AS author_id FROM comments c JOIN users u ON u.id=c.user_id WHERE c.id=?`).get(result.lastInsertRowid);
  io.emit("comments:changed",{postId});
  io.emit("posts:changed");
  res.json({comment});
});
app.delete("/api/comments/:id", requireAuth, (req,res) => {
  const comment=db.prepare("SELECT * FROM comments WHERE id=?").get(Number(req.params.id));
  if(!comment) return res.status(404).json({error:"댓글을 찾을 수 없어요."});
  if(comment.user_id !== req.session.user.id) return res.status(403).json({error:"작성자만 삭제할 수 있어요."});
  db.prepare("DELETE FROM comments WHERE id=?").run(comment.id);
  io.emit("comments:changed",{postId:comment.post_id});
  io.emit("posts:changed");
  res.json({ok:true});
});

io.on("connection", socket => {});
server.listen(PORT, () => console.log(`Deuktam running on ${PORT}`));
