// ══════════════════════════════════════════════════════════════════════════════
// GSTAT AI — Backend Server
// Enterprise GST Litigation & Appeal Drafting Platform
// Stack: Node.js / Express / Neon PostgreSQL
// ══════════════════════════════════════════════════════════════════════════════
"use strict";
const express=require("express");const cors=require("cors");const bcrypt=require("bcryptjs");
const jwt=require("jsonwebtoken");const {Pool}=require("pg");const multer=require("multer");
const {v4:uuid}=require("uuid");const nodemailer=require("nodemailer");

const app=express();
const PORT=process.env.PORT||4000;
const JWT=process.env.JWT_SECRET||"gstat-ai-secret-change-in-prod";
const DB=process.env.DATABASE_URL;
const pool=new Pool({connectionString:DB,ssl:{rejectUnauthorized:false},max:10});

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(cors({origin:process.env.ALLOWED_ORIGINS?.split(",")||["http://localhost:3000"],credentials:true}));
app.use(express.json({limit:"10mb"}));
app.use(express.urlencoded({extended:true,limit:"10mb"}));
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:50*1024*1024}});

// Security headers
app.use((req,res,next)=>{
  res.setHeader("X-Frame-Options","DENY");
  res.setHeader("X-Content-Type-Options","nosniff");
  res.setHeader("X-XSS-Protection","1; mode=block");
  next();
});

// ── Rate Limiter (in-memory) ──────────────────────────────────────────────────
const rateLimitMap=new Map();
const rateLimiter=(opts={})=>(req,res,next)=>{
  const{windowMs=15*60*1000,max=100,keyFn=r=>"ip:"+r.ip}=opts;
  const key=keyFn(req);const now=Date.now();
  if(!rateLimitMap.has(key))rateLimitMap.set(key,{count:0,reset:now+windowMs});
  const entry=rateLimitMap.get(key);
  if(now>entry.reset){entry.count=0;entry.reset=now+windowMs;}
  entry.count++;
  if(entry.count>max)return res.status(429).json({success:false,message:"Too many requests. Please slow down."});
  next();
};
setInterval(()=>{const now=Date.now();for(const[k,v]of rateLimitMap)if(now>v.reset)rateLimitMap.delete(k);},5*60*1000);

// ── Groq AI helper ────────────────────────────────────────────────────────────
const GROQ_KEY=process.env.GROQ_API_KEY||"";
async function groqChat(params){
  const res=await fetch("https://api.groq.com/openai/v1/chat/completions",{
    method:"POST",headers:{"Content-Type":"application/json","Authorization":`Bearer ${GROQ_KEY}`},
    body:JSON.stringify(params)
  });
  if(!res.ok){const e=await res.text();throw new Error("AI error: "+e.substring(0,200));}
  const d=await res.json();
  return d.choices?.[0]?.message?.content||"";
}

// ── Email helper ──────────────────────────────────────────────────────────────
async function sendEmail({to,subject,html}){
  const host=process.env.SMTP_HOST;
  const user=process.env.SMTP_USER;
  const pass=process.env.SMTP_PASS;
  const from=process.env.SMTP_FROM||user;
  if(!host||!user||!pass){
    console.error("❌ SMTP NOT CONFIGURED — Missing env vars:",{SMTP_HOST:!!host,SMTP_USER:!!user,SMTP_PASS:!!pass});
    throw new Error("Email service is not configured on the server. Please contact the administrator to set up SMTP (SMTP_HOST, SMTP_USER, SMTP_PASS in Render environment).");
  }
  console.log(`📧 Sending email to: ${to} | Subject: ${subject}`);
  const transporter=nodemailer.createTransport({
    host,port:parseInt(process.env.SMTP_PORT||"587"),
    secure:process.env.SMTP_PORT==="465",
    auth:{user,pass},
    tls:{rejectUnauthorized:false},
    connectionTimeout:15000,
    greetingTimeout:10000,
  });
  try{
    const info=await transporter.sendMail({from:`"GSTAT AI" <${from}>`,to,subject,html});
    console.log(`✅ Email sent: ${info.messageId} to ${to}`);
    return info;
  }catch(e){
    console.error(`❌ Email send FAILED to ${to}:`,e.message);
    if(e.message.includes("Invalid login")||e.message.includes("Username and Password"))
      throw new Error("SMTP authentication failed. Check SMTP_USER and SMTP_PASS in Render environment. For Gmail, use App Password (not your regular password).");
    if(e.message.includes("ECONNREFUSED")||e.message.includes("connect"))
      throw new Error("Cannot connect to email server. Check SMTP_HOST and SMTP_PORT in Render environment.");
    throw new Error("Email sending failed: "+e.message);
  }
}


function generateOTP(){return String(Math.floor(100000+Math.random()*900000));}
function logAudit(userId,action,details,req){
  pool.query("INSERT INTO audit_logs (id,user_id,action,details,ip_address) VALUES ($1,$2,$3,$4,$5)",
    [uuid(),userId||"anon",action,details||"",req?.ip||""]).catch(()=>{});
}

// ══════════════════════════════════════════════════════════════════════════════
// DATABASE SCHEMA — Auto-create on startup
// ══════════════════════════════════════════════════════════════════════════════
async function initDB(){
  const queries=[
// ── Users & Auth ──
`CREATE TABLE IF NOT EXISTS gstat_users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  phone TEXT NOT NULL,
  firm_name TEXT,
  role TEXT DEFAULT 'ca', -- 'admin' | 'advocate' | 'ca' | 'staff' | 'client'
  plan TEXT DEFAULT 'starter', -- 'starter' | 'professional' | 'firm' | 'enterprise'
  plan_expires_at TIMESTAMPTZ,
  is_admin BOOLEAN DEFAULT FALSE,
  is_suspended BOOLEAN DEFAULT FALSE,
  two_factor_enabled BOOLEAN DEFAULT FALSE,
  email_verified BOOLEAN DEFAULT FALSE,
  last_active_at TIMESTAMPTZ,
  locked_until TIMESTAMPTZ,
  failed_attempts INTEGER DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE TABLE IF NOT EXISTS gstat_sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  token_jti TEXT UNIQUE NOT NULL,
  device_info TEXT,
  ip_address TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE TABLE IF NOT EXISTS gstat_otp_codes (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  code TEXT NOT NULL,
  purpose TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  verified_at TIMESTAMPTZ,
  attempts INTEGER DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_sessions_user ON gstat_sessions(user_id)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_sessions_jti ON gstat_sessions(token_jti)`,

// ── Client Management ──
`CREATE TABLE IF NOT EXISTS gstat_clients (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  legal_name TEXT NOT NULL,
  trade_name TEXT,
  primary_gstin TEXT,
  pan TEXT,
  constitution_type TEXT, -- 'Pvt Ltd' | 'Partnership' | 'Proprietorship' | 'LLP' | 'HUF' | 'Trust'
  business_type TEXT, -- 'Manufacturer' | 'Trader' | 'Service' | 'Composition' | 'SEZ'
  annual_turnover TEXT, -- band: '<1Cr' | '1-5Cr' | '5-20Cr' | '>20Cr'
  address TEXT,
  city TEXT,
  state TEXT,
  pincode TEXT,
  contact_email TEXT,
  contact_phone TEXT,
  notes TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE TABLE IF NOT EXISTS gstat_client_gstins (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  gstin TEXT NOT NULL,
  state TEXT,
  status TEXT DEFAULT 'active', -- 'active' | 'cancelled' | 'suspended'
  registration_date DATE,
  cancellation_date DATE,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_clients_user ON gstat_clients(user_id)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_gstins_client ON gstat_client_gstins(client_id)`,

// ── Case / Matter Management ──
`CREATE TABLE IF NOT EXISTS gstat_cases (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  case_number TEXT UNIQUE NOT NULL,
  case_type TEXT NOT NULL, -- 'appeal' | 'reply' | 'audit' | 'refund' | 'other'
  forum TEXT, -- 'GSTAT' | 'Commissioner Appeals' | 'High Court' | 'Supreme Court'
  order_ref_no TEXT,
  order_date DATE,
  order_type TEXT,
  section_invoked TEXT,
  demand_tax REAL DEFAULT 0,
  demand_interest REAL DEFAULT 0,
  demand_penalty REAL DEFAULT 0,
  demand_total REAL DEFAULT 0,
  tax_period TEXT,
  issuing_officer TEXT,
  jurisdiction TEXT,
  priority TEXT DEFAULT 'medium', -- 'high' | 'medium' | 'low'
  status TEXT DEFAULT 'new',
  -- 'new' | 'documents_uploaded' | 'research_done' | 'draft_generated' | 'under_review' | 'filed' | 'decided' | 'closed'
  limitation_date DATE,
  next_hearing_date DATE,
  outcome TEXT, -- 'allowed' | 'dismissed' | 'partly_allowed' | 'pending'
  assigned_to TEXT, -- user_id of advocate/CA handling
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE TABLE IF NOT EXISTS gstat_hearings (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  hearing_date DATE NOT NULL,
  forum TEXT,
  notes TEXT,
  outcome TEXT,
  next_date DATE,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE TABLE IF NOT EXISTS gstat_case_timeline (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  event_type TEXT, -- 'notice' | 'reply' | 'order' | 'appeal' | 'hearing' | 'decision'
  event_date DATE,
  description TEXT,
  created_by TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_cases_user ON gstat_cases(user_id)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_cases_client ON gstat_cases(client_id)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_cases_status ON gstat_cases(status)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_cases_limit ON gstat_cases(limitation_date)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_hearings_case ON gstat_hearings(case_id)`,

// ── Document Management ──
`CREATE TABLE IF NOT EXISTS gstat_documents (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  case_id TEXT,
  file_name TEXT NOT NULL,
  file_type TEXT,
  file_size INTEGER,
  doc_category TEXT DEFAULT 'other',
  -- 'impugned_order' | 'scn' | 'reply' | 'evidence' | 'invoice' | 'prior_appeal' | 'court_order' | 'other'
  extracted_text TEXT,
  ocr_confidence REAL,
  version INTEGER DEFAULT 1,
  storage_key TEXT, -- S3/R2 key (Phase 2) — for now store as base64 in DB
  file_data BYTEA, -- store file in DB for Phase 1 (remove in Phase 2 with S3)
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_docs_case ON gstat_documents(case_id)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_docs_user ON gstat_documents(user_id)`,

// ── Legal Library (Global — admin-managed + user uploads) ──
`CREATE TABLE IF NOT EXISTS gstat_legal_refs (
  id TEXT PRIMARY KEY,
  uploaded_by TEXT NOT NULL,
  is_global BOOLEAN DEFAULT FALSE, -- TRUE = admin upload, visible to all users; FALSE = user's own upload
  ref_type TEXT NOT NULL,
  -- 'act_section' | 'rule' | 'circular' | 'notification' | 'gst_council' | 'gstat_order' | 'hc_order' | 'sc_order' | 'aar' | 'user_upload'
  act_name TEXT,
  reference_no TEXT,
  title TEXT NOT NULL,
  court_name TEXT,
  case_citation TEXT,
  case_date DATE,
  jurisdiction TEXT, -- for HC orders: 'Delhi' | 'Bombay' | 'Madras' | 'Allahabad' etc.
  tags TEXT,
  keywords TEXT,
  full_text TEXT NOT NULL,
  summary TEXT, -- AI-generated summary (populated on upload)
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_legalrefs_type ON gstat_legal_refs(ref_type)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_legalrefs_global ON gstat_legal_refs(is_global)`,

// ── Appeals ──
`CREATE TABLE IF NOT EXISTS gstat_appeals (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  case_id TEXT NOT NULL,
  appeal_to TEXT DEFAULT 'GSTAT',
  order_ref_no TEXT,
  order_date DATE,
  order_type TEXT,
  section_invoked TEXT,
  demand_amount REAL DEFAULT 0,
  tax_period TEXT,
  issuing_officer TEXT,
  jurisdiction TEXT,
  order_text TEXT,
  facts_summary TEXT,
  grounds JSONB DEFAULT '[]',
  delay_days INTEGER DEFAULT 0,
  condonation_reason TEXT,
  prayer TEXT,
  annexures JSONB DEFAULT '[]',
  risk_analysis JSONB DEFAULT '{}',
  ai_draft TEXT,
  references_used JSONB DEFAULT '[]',
  status TEXT DEFAULT 'draft', -- 'draft' | 'reviewed' | 'filed'
  filed_date DATE,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE INDEX IF NOT EXISTS idx_gstat_appeals_case ON gstat_appeals(case_id)`,

// ── AI Research Sessions ──
`CREATE TABLE IF NOT EXISTS gstat_research (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  case_id TEXT,
  query TEXT NOT NULL,
  search_mode TEXT, -- 'section' | 'rule' | 'circular' | 'keyword' | 'similar_case' | 'chat'
  results JSONB DEFAULT '[]',
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,

// ── Audit Log ──
`CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  action TEXT,
  details TEXT,
  ip_address TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
)`,
`CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_logs(user_id)`,
  ];

  for(const q of queries){
    await pool.query(q).catch(e=>console.log("Schema note:",e.message.substring(0,80)));
  }
  // ── ALTER TABLE — add missing columns if table already existed without them ──
  const alterQueries=[
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS password_hash TEXT`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS failed_attempts INTEGER DEFAULT 0`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS last_active_at TIMESTAMPTZ`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS two_factor_enabled BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS plan TEXT DEFAULT 'starter'`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS plan_expires_at TIMESTAMPTZ`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS is_suspended BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE gstat_cases ADD COLUMN IF NOT EXISTS outcome TEXT`,
    `ALTER TABLE gstat_cases ADD COLUMN IF NOT EXISTS assigned_to TEXT`,
    `ALTER TABLE gstat_cases ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()`,
    `ALTER TABLE gstat_appeals ADD COLUMN IF NOT EXISTS filed_date DATE`,
    `ALTER TABLE gstat_appeals ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()`,
    `ALTER TABLE gstat_documents ADD COLUMN IF NOT EXISTS ocr_confidence REAL`,
    `ALTER TABLE gstat_documents ADD COLUMN IF NOT EXISTS version INTEGER DEFAULT 1`,
    `ALTER TABLE gstat_documents ADD COLUMN IF NOT EXISTS storage_key TEXT`,
    `ALTER TABLE gstat_legal_refs ADD COLUMN IF NOT EXISTS summary TEXT`,
    `ALTER TABLE gstat_legal_refs ADD COLUMN IF NOT EXISTS jurisdiction TEXT`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS language TEXT DEFAULT 'english'`,
    `ALTER TABLE gstat_users ADD COLUMN IF NOT EXISTS email_otp_verified BOOLEAN DEFAULT FALSE`,
  ];
  for(const q of alterQueries){
    await pool.query(q).catch(e=>console.log("Alter note:",e.message.substring(0,60)));
  }
  console.log("✅ GSTAT AI database schema initialized");
}

// ── Health check ─────────────────────────────────────────────────────────────
app.get("/health",(_,res)=>res.json({status:"ok",service:"GSTAT AI",ts:new Date().toISOString()}));

// ══════════════════════════════════════════════════════════════════════════════
// AUTH — Register, Login (Email+Pass / Phone OTP), Sessions, 2FA
// ══════════════════════════════════════════════════════════════════════════════

// JWT auth middleware
const auth=async(req,res,next)=>{
  let token=null;
  const h=req.headers.authorization;
  if(h&&h.startsWith("Bearer "))token=h.split(" ")[1];
  else if(req.query?.token)token=req.query.token; // for download links
  if(!token||token==="null")return res.status(401).json({success:false,message:"Please login to continue"});
  try{
    const payload=jwt.verify(token,JWT);
    const sess=await pool.query("SELECT * FROM gstat_sessions WHERE token_jti=$1 AND expires_at>NOW()",[payload.jti]);
    if(!sess.rows[0])return res.status(401).json({success:false,message:"Session expired. Please login again."});
    const user=await pool.query("SELECT * FROM gstat_users WHERE id=$1",[payload.uid]);
    if(!user.rows[0])return res.status(401).json({success:false,message:"User not found"});
    if(user.rows[0].is_suspended)return res.status(403).json({success:false,message:"Account suspended. Contact admin."});
    // Update last active
    pool.query("UPDATE gstat_users SET last_active_at=NOW() WHERE id=$1",[payload.uid]).catch(()=>{});
    req.user=user.rows[0];next();
  }catch(e){res.status(401).json({success:false,message:"Invalid or expired token. Please login again."});}
};

// Admin-only middleware
const requireAdmin=(req,res,next)=>{
  if(!req.user?.is_admin)return res.status(403).json({success:false,message:"Admin access required"});
  next();
};

// Issue JWT session
async function issueSession(user,req){
  const jti=uuid();
  const expiresAt=new Date(Date.now()+7*24*60*60*1000); // 7 days
  await pool.query("INSERT INTO gstat_sessions(id,user_id,token_jti,device_info,ip_address,expires_at) VALUES($1,$2,$3,$4,$5,$6)",
    [uuid(),user.id,jti,req.headers["user-agent"]?.substring(0,200)||"",req.ip||"",expiresAt]);
  return jwt.sign({uid:user.id,email:user.email,role:user.role,jti},JWT,{expiresIn:"7d"});
}

// ── Register ──
app.post("/api/auth/register",rateLimiter({max:10,windowMs:60*60*1000}),async(req,res)=>{
  try{
    const{name,email,phone,firm_name,role="ca",password}=req.body;
    if(!name||!email||!phone||!password)return res.status(400).json({success:false,message:"Name, email, phone and password are required"});
    const cleanPhone=String(phone).replace(/\D/g,"").slice(-10);
    if(cleanPhone.length!==10)return res.status(400).json({success:false,message:"Enter a valid 10-digit mobile number"});
    if(password.length<8)return res.status(400).json({success:false,message:"Password must be at least 8 characters"});
    const exists=await pool.query("SELECT id FROM gstat_users WHERE email=$1",[email.toLowerCase()]);
    if(exists.rows[0])return res.status(400).json({success:false,message:"This email is already registered. Please login."});
    const hash=await bcrypt.hash(password,12);
    const id=uuid();
    await pool.query("INSERT INTO gstat_users(id,name,email,phone,firm_name,role,password_hash) VALUES($1,$2,$3,$4,$5,$6,$7)",
      [id,name.trim(),email.toLowerCase().trim(),cleanPhone,firm_name?.trim()||null,role,hash]);
    // Send email verification OTP
    const smtpOk=!!(process.env.SMTP_HOST&&process.env.SMTP_USER&&process.env.SMTP_PASS);
    if(smtpOk){
      const verifyCode=generateOTP();const verifyId=uuid();
      await pool.query("INSERT INTO gstat_otp_codes(id,user_id,code,purpose,expires_at) VALUES($1,$2,$3,'email_verify',NOW()+interval '30 minutes')",[verifyId,id,verifyCode]);
      const tempToken=jwt.sign({uid:id,otp:verifyId,purpose:"email_verify"},JWT,{expiresIn:"30m"});
      // Send verification email — will throw if SMTP not configured
      await sendEmail({to:email.toLowerCase().trim(),
        subject:"GSTAT AI — Verify Your Email OTP",
        html:`<div style="font-family:Arial,sans-serif;max-width:500px;margin:auto;padding:24px">
          <div style="background:#0B6623;padding:16px 24px;border-radius:8px 8px 0 0;text-align:center">
            <h2 style="color:#fff;margin:0;font-size:22px">GSTAT AI</h2>
            <p style="color:rgba(255,255,255,0.8);margin:4px 0 0;font-size:11px">GST Litigation &amp; Appeal Drafting Platform</p>
          </div>
          <div style="border:1px solid #e2e8f0;border-top:none;border-radius:0 0 8px 8px;padding:24px">
            <p style="color:#1a2b4e">Hi <b>${name.trim()}</b>,</p>
            <p style="color:#4a5568;font-size:14px">Welcome to GSTAT AI! Please verify your email address with the OTP below to activate your account.</p>
            <div style="background:#f0fdf4;border:2px solid #0B6623;border-radius:8px;padding:24px;text-align:center;margin:20px 0">
              <p style="color:#166534;font-size:12px;margin:0 0 10px;font-weight:700">YOUR VERIFICATION OTP</p>
              <div style="font-size:40px;font-weight:900;letter-spacing:10px;color:#0B6623;font-family:monospace">${verifyCode}</div>
              <p style="color:#94a3b8;font-size:11px;margin:10px 0 0">Valid for 30 minutes · Do not share with anyone</p>
            </div>
            <p style="color:#94a3b8;font-size:11px">If you did not create a GSTAT AI account, please ignore this email.</p>
          </div>
        </div>`});
      logAudit(id,"register_otp_sent",`email:${email.toLowerCase().trim()}`,req);
      return res.status(201).json({success:true,require_email_verify:true,
        verify_token:tempToken,sent_to:email.toLowerCase().trim(),
        message:`OTP sent to ${email.toLowerCase().trim()}. Please verify your email to complete registration.`});
    }
    // SMTP not configured — skip email verify (dev/no-smtp mode)
    await pool.query("UPDATE gstat_users SET email_otp_verified=TRUE WHERE id=$1",[id]);
    const userObj={id,name:name.trim(),email:email.toLowerCase().trim(),firm_name:firm_name||null,role};
    const token=await issueSession(userObj,req);
    logAudit(id,"register",`role:${role}`,req);
    res.status(201).json({success:true,token,user:{...userObj,is_admin:false}});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Verify Email OTP (after registration) ──
app.post("/api/auth/verify-email",async(req,res)=>{
  try{
    const{verify_token,code}=req.body;
    if(!verify_token||!code)return res.status(400).json({success:false,message:"Verify token and OTP required"});
    let payload;
    try{payload=jwt.verify(verify_token,JWT);}catch(e){return res.status(401).json({success:false,message:"OTP session expired. Please register again."});}
    if(payload.purpose!=="email_verify")return res.status(400).json({success:false,message:"Invalid token"});
    const otpR=await pool.query("SELECT * FROM gstat_otp_codes WHERE id=$1 AND user_id=$2",[payload.otp,payload.uid]);
    const otp=otpR.rows[0];
    if(!otp||otp.verified_at)return res.status(400).json({success:false,message:otp?.verified_at?"OTP already used. Please login.":"OTP not found"});
    if(new Date(otp.expires_at)<new Date())return res.status(400).json({success:false,message:"OTP expired. Please register again."});
    if(otp.attempts>=5)return res.status(429).json({success:false,message:"Too many wrong attempts."});
    if(otp.code!==String(code).trim()){
      await pool.query("UPDATE gstat_otp_codes SET attempts=attempts+1 WHERE id=$1",[otp.id]);
      return res.status(401).json({success:false,message:`Incorrect OTP. ${4-otp.attempts} attempt(s) remaining.`});
    }
    await pool.query("UPDATE gstat_otp_codes SET verified_at=NOW() WHERE id=$1",[otp.id]);
    await pool.query("UPDATE gstat_users SET email_otp_verified=TRUE WHERE id=$1",[payload.uid]);
    const userR=await pool.query("SELECT * FROM gstat_users WHERE id=$1",[payload.uid]);
    const user=userR.rows[0];
    const userObj={id:user.id,name:user.name,email:user.email,firm_name:user.firm_name,role:user.role};
    const token=await issueSession(userObj,req);
    logAudit(user.id,"email_verified_and_registered",null,req);
    res.json({success:true,token,user:{...userObj,is_admin:user.is_admin,plan:user.plan},
      message:"✅ Email verified! Welcome to GSTAT AI."});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Language settings ──
app.put("/api/auth/language",auth,async(req,res)=>{
  try{
    const{language}=req.body;
    const valid=["english","hindi","hinglish"];
    if(!valid.includes(language))return res.status(400).json({success:false,message:"Valid options: english, hindi, hinglish"});
    await pool.query("UPDATE gstat_users SET language=$1 WHERE id=$2",[language,req.user.id]);
    res.json({success:true,message:"Language updated",language});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Login (Email + Password) ──
app.post("/api/auth/login",rateLimiter({max:15,windowMs:15*60*1000}),async(req,res)=>{
  try{
    const{email,password}=req.body;
    if(!email||!password)return res.status(400).json({success:false,message:"Email and password required"});
    const r=await pool.query("SELECT * FROM gstat_users WHERE email=$1",[email.toLowerCase().trim()]);
    const user=r.rows[0];
    if(!user)return res.status(401).json({success:false,message:"No account found with this email. Please register first."});
    if(user.is_suspended)return res.status(403).json({success:false,message:"Account suspended. Contact admin."});
    if(user.locked_until&&new Date(user.locked_until)>new Date())
      return res.status(429).json({success:false,message:`Account locked until ${new Date(user.locked_until).toLocaleTimeString("en-IN")}. Too many failed attempts.`});
    const ok=await bcrypt.compare(password,user.password_hash||"");
    if(!ok){
      const attempts=(user.failed_attempts||0)+1;
      const lockUntil=attempts>=5?new Date(Date.now()+15*60*1000):null;
      await pool.query("UPDATE gstat_users SET failed_attempts=$1,locked_until=$2 WHERE id=$3",[attempts,lockUntil,user.id]);
      logAudit(user.id,"login_failed",`attempt:${attempts}`,req);
      return res.status(401).json({success:false,message:attempts>=5?"Account locked for 15 minutes after 5 failed attempts.":`Wrong password. ${5-attempts} attempt(s) remaining.`});
    }
    await pool.query("UPDATE gstat_users SET failed_attempts=0,locked_until=NULL WHERE id=$1",[user.id]);
    // 2FA check
    const smtpOk=!!(process.env.SMTP_HOST&&process.env.SMTP_USER&&process.env.SMTP_PASS);
    if(user.two_factor_enabled&&smtpOk){
      const code=generateOTP();const otpId=uuid();
      await pool.query("INSERT INTO gstat_otp_codes(id,user_id,code,purpose,expires_at) VALUES($1,$2,$3,'login',NOW()+interval '10 minutes')",[otpId,user.id,code]);
      const tempToken=jwt.sign({uid:user.id,otp:otpId,purpose:"login_otp"},JWT,{expiresIn:"10m"});
      try{await sendEmail({to:user.email,subject:"GSTAT AI — Login OTP",html:`<p>Your login OTP is <b style="font-size:22px;letter-spacing:4px">${code}</b>. Valid for 10 minutes.</p>`});}catch(e){}
      return res.json({success:true,require_otp:true,otp_token:tempToken,sent_to:user.email.replace(/(.{2}).+(@.+)/,"$1***$2")});
    }
    const userObj={id:user.id,name:user.name,email:user.email,firm_name:user.firm_name,role:user.role};
    const token=await issueSession(userObj,req);
    logAudit(user.id,"login_success",null,req);
    res.json({success:true,token,user:{...userObj,is_admin:user.is_admin,plan:user.plan}});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Verify 2FA / Email OTP ──
app.post("/api/auth/verify-otp",rateLimiter({max:20,windowMs:15*60*1000}),async(req,res)=>{
  try{
    const{otp_token,code}=req.body;
    if(!otp_token||!code)return res.status(400).json({success:false,message:"OTP token and code required"});
    let payload;
    try{payload=jwt.verify(otp_token,JWT);}catch(e){return res.status(401).json({success:false,message:"OTP session expired. Please try again."});}
    const otpR=await pool.query("SELECT * FROM gstat_otp_codes WHERE id=$1 AND user_id=$2",[payload.otp,payload.uid]);
    const otp=otpR.rows[0];
    if(!otp||otp.verified_at)return res.status(400).json({success:false,message:otp?.verified_at?"OTP already used":"OTP not found"});
    if(new Date(otp.expires_at)<new Date())return res.status(400).json({success:false,message:"OTP expired. Please request again."});
    if(otp.attempts>=5)return res.status(429).json({success:false,message:"Too many wrong attempts. Request a new OTP."});
    if(otp.code!==String(code).trim()){
      await pool.query("UPDATE gstat_otp_codes SET attempts=attempts+1 WHERE id=$1",[otp.id]);
      return res.status(401).json({success:false,message:`Incorrect OTP. ${4-otp.attempts} attempt(s) remaining.`});
    }
    await pool.query("UPDATE gstat_otp_codes SET verified_at=NOW() WHERE id=$1",[otp.id]);
    const userR=await pool.query("SELECT * FROM gstat_users WHERE id=$1",[payload.uid]);
    const user=userR.rows[0];
    const userObj={id:user.id,name:user.name,email:user.email,firm_name:user.firm_name,role:user.role};
    const token=await issueSession(userObj,req);
    logAudit(user.id,"otp_login_success",null,req);
    res.json({success:true,token,user:{...userObj,is_admin:user.is_admin,plan:user.plan}});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Phone OTP — Step 1: request ──
app.post("/api/auth/phone-otp-request",rateLimiter({max:8,windowMs:15*60*1000}),async(req,res)=>{
  try{
    const{phone}=req.body;
    const cleaned=String(phone||"").replace(/\D/g,"").slice(-10);
    if(cleaned.length!==10)return res.status(400).json({success:false,message:"Enter a valid 10-digit mobile number"});
    const r=await pool.query("SELECT * FROM gstat_users WHERE phone=$1",[cleaned]);
    if(!r.rows[0])return res.status(404).json({success:false,message:"No account found with this mobile number. Please register first."});
    const user=r.rows[0];
    if(user.is_suspended)return res.status(403).json({success:false,message:"Account suspended. Contact admin."});
    const smtpOk=!!(process.env.SMTP_HOST&&process.env.SMTP_USER&&process.env.SMTP_PASS);
    if(!smtpOk)return res.status(503).json({success:false,message:"OTP service is not configured. Please use email + password login."});
    const code=generateOTP();const otpId=uuid();
    await pool.query("INSERT INTO gstat_otp_codes(id,user_id,code,purpose,expires_at) VALUES($1,$2,$3,'phone_login',NOW()+interval '10 minutes')",[otpId,user.id,code]);
    const tempToken=jwt.sign({uid:user.id,otp:otpId,purpose:"phone_login"},JWT,{expiresIn:"10m"});
    await sendEmail({to:user.email,subject:"GSTAT AI — Phone Login OTP",html:`<p>Hi ${user.name},</p><p>Your login OTP is <b style="font-size:22px;letter-spacing:4px">${code}</b>. Valid for 10 minutes. Do not share this with anyone.</p>`});
    const maskedEmail=user.email.replace(/(.{2}).+(@.+)/,"$1***$2");
    res.json({success:true,otp_token:tempToken,sent_to:maskedEmail,message:`OTP sent to your registered email ${maskedEmail}`});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Phone OTP — Step 2: verify ──
app.post("/api/auth/phone-otp-verify",rateLimiter({max:15,windowMs:15*60*1000}),async(req,res)=>{
  try{
    const{otp_token,code}=req.body;
    if(!otp_token||!code)return res.status(400).json({success:false,message:"OTP token and code required"});
    let payload;
    try{payload=jwt.verify(otp_token,JWT);}catch(e){return res.status(401).json({success:false,message:"OTP session expired"});}
    const otpR=await pool.query("SELECT * FROM gstat_otp_codes WHERE id=$1 AND user_id=$2",[payload.otp,payload.uid]);
    const otp=otpR.rows[0];
    if(!otp||otp.verified_at)return res.status(400).json({success:false,message:otp?.verified_at?"OTP already used":"OTP not found"});
    if(new Date(otp.expires_at)<new Date())return res.status(400).json({success:false,message:"OTP expired"});
    if(otp.attempts>=5)return res.status(429).json({success:false,message:"Too many wrong attempts"});
    if(otp.code!==String(code).trim()){
      await pool.query("UPDATE gstat_otp_codes SET attempts=attempts+1 WHERE id=$1",[otp.id]);
      return res.status(401).json({success:false,message:`Incorrect OTP. ${4-otp.attempts} attempt(s) remaining.`});
    }
    await pool.query("UPDATE gstat_otp_codes SET verified_at=NOW() WHERE id=$1",[otp.id]);
    const userR=await pool.query("SELECT * FROM gstat_users WHERE id=$1",[payload.uid]);
    const user=userR.rows[0];
    const userObj={id:user.id,name:user.name,email:user.email,firm_name:user.firm_name,role:user.role};
    const token=await issueSession(userObj,req);
    logAudit(user.id,"phone_otp_login_success",null,req);
    res.json({success:true,token,user:{...userObj,is_admin:user.is_admin,plan:user.plan}});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Session management ──
app.post("/api/auth/heartbeat",auth,async(req,res)=>{
  await pool.query("UPDATE gstat_users SET last_active_at=NOW() WHERE id=$1",[req.user.id]);
  res.json({success:true});
});
app.post("/api/auth/logout",auth,async(req,res)=>{
  try{
    const h=req.headers.authorization;const t=h?.split(" ")[1];
    if(t){const p=jwt.decode(t);if(p?.jti)await pool.query("DELETE FROM gstat_sessions WHERE token_jti=$1",[p.jti]);}
    logAudit(req.user.id,"logout",null,req);
    res.json({success:true});
  }catch(e){res.json({success:true});}
});
app.get("/api/auth/sessions",auth,async(req,res)=>{
  const r=await pool.query("SELECT id,device_info,ip_address,created_at,expires_at FROM gstat_sessions WHERE user_id=$1 AND expires_at>NOW() ORDER BY created_at DESC",[req.user.id]);
  res.json({success:true,sessions:r.rows});
});
app.delete("/api/auth/sessions/:id",auth,async(req,res)=>{
  await pool.query("DELETE FROM gstat_sessions WHERE id=$1 AND user_id=$2",[req.params.id,req.user.id]);
  res.json({success:true});
});
app.post("/api/auth/change-password",auth,async(req,res)=>{
  try{
    const{current_password,new_password}=req.body;
    if(!current_password||!new_password||new_password.length<8)return res.status(400).json({success:false,message:"New password must be at least 8 characters"});
    const r=await pool.query("SELECT password_hash FROM gstat_users WHERE id=$1",[req.user.id]);
    const ok=await bcrypt.compare(current_password,r.rows[0]?.password_hash||"");
    if(!ok)return res.status(401).json({success:false,message:"Current password is incorrect"});
    const hash=await bcrypt.hash(new_password,12);
    await pool.query("UPDATE gstat_users SET password_hash=$1 WHERE id=$2",[hash,req.user.id]);
    await pool.query("DELETE FROM gstat_sessions WHERE user_id=$1",[req.user.id]); // revoke all sessions
    logAudit(req.user.id,"password_changed",null,req);
    res.json({success:true,message:"Password changed. Please login again."});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Profile ──
app.get("/api/auth/profile",auth,async(req,res)=>{
  const r=await pool.query("SELECT id,name,email,phone,firm_name,role,plan,is_admin,email_verified,two_factor_enabled,created_at FROM gstat_users WHERE id=$1",[req.user.id]);
  res.json({success:true,user:r.rows[0]});
});
app.put("/api/auth/profile",auth,async(req,res)=>{
  try{
    const{name,firm_name,phone}=req.body;
    const cleanPhone=phone?String(phone).replace(/\D/g,"").slice(-10):req.user.phone;
    await pool.query("UPDATE gstat_users SET name=$1,firm_name=$2,phone=$3 WHERE id=$4",[name||req.user.name,firm_name||req.user.firm_name,cleanPhone,req.user.id]);
    res.json({success:true,message:"Profile updated"});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Admin claim (one-time, remove key after claiming) ──
app.post("/api/admin/claim",rateLimiter({max:5,windowMs:60*60*1000}),auth,async(req,res)=>{
  const{setup_key}=req.body;
  const ADMIN_KEY=process.env.ADMIN_SETUP_KEY;
  if(!ADMIN_KEY)return res.status(400).json({success:false,message:"Admin setup key not configured on server"});
  if(setup_key!==ADMIN_KEY)return res.status(401).json({success:false,message:"Invalid setup key"});
  await pool.query("UPDATE gstat_users SET is_admin=TRUE,role='admin' WHERE id=$1",[req.user.id]);
  logAudit(req.user.id,"admin_claimed",null,req);
  res.json({success:true,message:"✅ Admin access granted! Remove ADMIN_SETUP_KEY from environment now."});
});
app.get("/api/admin/me",auth,async(req,res)=>{
  res.json({success:true,is_admin:!!req.user.is_admin,role:req.user.role});
});

// ══════════════════════════════════════════════════════════════════════════════
// CLIENT MANAGEMENT
// ══════════════════════════════════════════════════════════════════════════════

app.get("/api/clients",auth,async(req,res)=>{
  try{
    const{search=""}=req.query;
    let q=`SELECT c.*,
      (SELECT COUNT(*) FROM gstat_cases WHERE client_id=c.id) as case_count,
      (SELECT COUNT(*) FROM gstat_client_gstins WHERE client_id=c.id) as gstin_count
      FROM gstat_clients c WHERE c.user_id=$1`;
    const p=[req.user.id];
    if(search){q+=` AND (c.legal_name ILIKE $2 OR c.trade_name ILIKE $2 OR c.primary_gstin ILIKE $2)`;p.push(`%${search}%`);}
    q+=" ORDER BY c.legal_name ASC";
    const r=await pool.query(q,p);
    res.json({success:true,clients:r.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.get("/api/clients/:id",auth,async(req,res)=>{
  try{
    const r=await pool.query("SELECT * FROM gstat_clients WHERE id=$1 AND user_id=$2",[req.params.id,req.user.id]);
    if(!r.rows[0])return res.status(404).json({success:false,message:"Client not found"});
    const gstins=await pool.query("SELECT * FROM gstat_client_gstins WHERE client_id=$1 ORDER BY created_at",[req.params.id]);
    const cases=await pool.query("SELECT id,case_number,case_type,forum,status,demand_total,limitation_date,next_hearing_date,created_at FROM gstat_cases WHERE client_id=$1 AND user_id=$2 ORDER BY created_at DESC",[req.params.id,req.user.id]);
    res.json({success:true,client:r.rows[0],gstins:gstins.rows,cases:cases.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.post("/api/clients",auth,async(req,res)=>{
  try{
    const d=req.body;
    if(!d.legal_name)return res.status(400).json({success:false,message:"Legal name is required"});
    const id=uuid();
    await pool.query(`INSERT INTO gstat_clients
      (id,user_id,legal_name,trade_name,primary_gstin,pan,constitution_type,business_type,
       annual_turnover,address,city,state,pincode,contact_email,contact_phone,notes)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
      [id,req.user.id,d.legal_name.trim(),d.trade_name?.trim()||null,d.primary_gstin?.toUpperCase()||null,
       d.pan?.toUpperCase()||null,d.constitution_type||null,d.business_type||null,
       d.annual_turnover||null,d.address||null,d.city||null,d.state||null,d.pincode||null,
       d.contact_email||null,d.contact_phone||null,d.notes||null]);
    // Add primary GSTIN to gstins table if provided
    if(d.primary_gstin){
      await pool.query("INSERT INTO gstat_client_gstins(id,client_id,gstin,state,status) VALUES($1,$2,$3,$4,'active')",
        [uuid(),id,d.primary_gstin.toUpperCase(),d.state||null]);
    }
    const saved=await pool.query("SELECT * FROM gstat_clients WHERE id=$1",[id]);
    res.status(201).json({success:true,client:saved.rows[0]});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.put("/api/clients/:id",auth,async(req,res)=>{
  try{
    const d=req.body;
    await pool.query(`UPDATE gstat_clients SET
      legal_name=$1,trade_name=$2,primary_gstin=$3,pan=$4,constitution_type=$5,
      business_type=$6,annual_turnover=$7,address=$8,city=$9,state=$10,
      pincode=$11,contact_email=$12,contact_phone=$13,notes=$14
      WHERE id=$15 AND user_id=$16`,
      [d.legal_name,d.trade_name||null,d.primary_gstin?.toUpperCase()||null,d.pan?.toUpperCase()||null,
       d.constitution_type||null,d.business_type||null,d.annual_turnover||null,
       d.address||null,d.city||null,d.state||null,d.pincode||null,
       d.contact_email||null,d.contact_phone||null,d.notes||null,
       req.params.id,req.user.id]);
    res.json({success:true,message:"Client updated"});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.delete("/api/clients/:id",auth,async(req,res)=>{
  try{
    const cases=await pool.query("SELECT COUNT(*) FROM gstat_cases WHERE client_id=$1",[req.params.id]);
    if(parseInt(cases.rows[0].count)>0)
      return res.status(400).json({success:false,message:"Cannot delete client with existing cases. Close all cases first."});
    await pool.query("DELETE FROM gstat_client_gstins WHERE client_id=$1",[req.params.id]);
    await pool.query("DELETE FROM gstat_clients WHERE id=$1 AND user_id=$2",[req.params.id,req.user.id]);
    res.json({success:true});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// Additional GSTINs for a client
app.post("/api/clients/:id/gstins",auth,async(req,res)=>{
  try{
    const{gstin,state,status="active",registration_date}=req.body;
    if(!gstin||gstin.length!==15)return res.status(400).json({success:false,message:"Valid 15-char GSTIN required"});
    const id=uuid();
    await pool.query("INSERT INTO gstat_client_gstins(id,client_id,gstin,state,status,registration_date) VALUES($1,$2,$3,$4,$5,$6)",
      [id,req.params.id,gstin.toUpperCase(),state||null,status,registration_date||null]);
    res.json({success:true,id});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});
app.delete("/api/clients/:id/gstins/:gid",auth,async(req,res)=>{
  try{await pool.query("DELETE FROM gstat_client_gstins WHERE id=$1 AND client_id=$2",[req.params.gid,req.params.id]);res.json({success:true});}
  catch(e){res.status(500).json({success:false,message:e.message});}
});

// ══════════════════════════════════════════════════════════════════════════════
// CASE MANAGEMENT
// ══════════════════════════════════════════════════════════════════════════════

// Generate unique case number
async function genCaseNo(userId){
  const user=await pool.query("SELECT firm_name FROM gstat_users WHERE id=$1",[userId]);
  const firm=(user.rows[0]?.firm_name||"GSTAT").replace(/[^A-Za-z]/g,"").toUpperCase().substring(0,4)||"GSTAT";
  const year=new Date().getFullYear();
  const count=await pool.query("SELECT COUNT(*) FROM gstat_cases WHERE user_id=$1",[userId]);
  const seq=String(parseInt(count.rows[0].count)+1).padStart(4,"0");
  return`${firm}-${year}-${seq}`;
}

// Limitation date calculator
function calcLimitationDate(orderDate,forum){
  if(!orderDate)return null;
  const d=new Date(orderDate);
  const months=forum?.toLowerCase().includes("tribunal")||forum?.toLowerCase().includes("gstat")?3:
                forum?.toLowerCase().includes("commissioner")||forum?.toLowerCase().includes("appellate")?3:6;
  d.setMonth(d.getMonth()+months);
  return d.toISOString().split("T")[0];
}

app.get("/api/cases",auth,async(req,res)=>{
  try{
    const{client_id,status,priority,search=""}=req.query;
    let q=`SELECT ca.*,
      cl.legal_name as client_name, cl.primary_gstin,
      (SELECT COUNT(*) FROM gstat_documents WHERE case_id=ca.id) as doc_count,
      (SELECT COUNT(*) FROM gstat_appeals WHERE case_id=ca.id) as appeal_count,
      CASE WHEN ca.limitation_date IS NOT NULL AND ca.limitation_date < CURRENT_DATE AND ca.status NOT IN ('filed','decided','closed') THEN 'overdue'
           WHEN ca.limitation_date IS NOT NULL AND ca.limitation_date <= CURRENT_DATE + INTERVAL '7 days' AND ca.status NOT IN ('filed','decided','closed') THEN 'critical'
           WHEN ca.limitation_date IS NOT NULL AND ca.limitation_date <= CURRENT_DATE + INTERVAL '30 days' AND ca.status NOT IN ('filed','decided','closed') THEN 'warning'
           ELSE 'ok' END as deadline_status
      FROM gstat_cases ca
      JOIN gstat_clients cl ON ca.client_id=cl.id
      WHERE ca.user_id=$1`;
    const p=[req.user.id];
    if(client_id){q+=` AND ca.client_id=$${p.length+1}`;p.push(client_id);}
    if(status){q+=` AND ca.status=$${p.length+1}`;p.push(status);}
    if(priority){q+=` AND ca.priority=$${p.length+1}`;p.push(priority);}
    if(search){q+=` AND (ca.case_number ILIKE $${p.length+1} OR cl.legal_name ILIKE $${p.length+1} OR ca.order_ref_no ILIKE $${p.length+1})`;p.push(`%${search}%`);}
    q+=" ORDER BY ca.limitation_date ASC NULLS LAST, ca.created_at DESC";
    const r=await pool.query(q,p);
    res.json({success:true,cases:r.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.get("/api/cases/:id",auth,async(req,res)=>{
  try{
    const r=await pool.query(`SELECT ca.*,cl.legal_name as client_name,cl.primary_gstin,cl.state as client_state
      FROM gstat_cases ca JOIN gstat_clients cl ON ca.client_id=cl.id
      WHERE ca.id=$1 AND ca.user_id=$2`,[req.params.id,req.user.id]);
    if(!r.rows[0])return res.status(404).json({success:false,message:"Case not found"});
    const hearings=await pool.query("SELECT * FROM gstat_hearings WHERE case_id=$1 ORDER BY hearing_date DESC",[req.params.id]);
    const timeline=await pool.query("SELECT * FROM gstat_case_timeline WHERE case_id=$1 ORDER BY event_date ASC",[req.params.id]);
    const docs=await pool.query("SELECT id,file_name,doc_category,file_type,file_size,created_at FROM gstat_documents WHERE case_id=$1 ORDER BY created_at DESC",[req.params.id]);
    const appeals=await pool.query("SELECT id,appeal_to,status,ai_draft IS NOT NULL as has_draft,created_at FROM gstat_appeals WHERE case_id=$1 ORDER BY created_at DESC",[req.params.id]);
    res.json({success:true,case:r.rows[0],hearings:hearings.rows,timeline:timeline.rows,documents:docs.rows,appeals:appeals.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.post("/api/cases",auth,async(req,res)=>{
  try{
    const d=req.body;
    if(!d.client_id||!d.case_type)return res.status(400).json({success:false,message:"Client and case type are required"});
    const caseNo=await genCaseNo(req.user.id);
    const limitDate=calcLimitationDate(d.order_date,d.forum);
    const demandTotal=(parseFloat(d.demand_tax)||0)+(parseFloat(d.demand_interest)||0)+(parseFloat(d.demand_penalty)||0);
    const id=uuid();
    await pool.query(`INSERT INTO gstat_cases
      (id,user_id,client_id,case_number,case_type,forum,order_ref_no,order_date,order_type,
       section_invoked,demand_tax,demand_interest,demand_penalty,demand_total,tax_period,
       issuing_officer,jurisdiction,priority,limitation_date,assigned_to)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
      [id,req.user.id,d.client_id,caseNo,d.case_type,d.forum||null,d.order_ref_no||null,
       d.order_date||null,d.order_type||null,d.section_invoked||null,
       parseFloat(d.demand_tax)||0,parseFloat(d.demand_interest)||0,parseFloat(d.demand_penalty)||0,
       demandTotal,d.tax_period||null,d.issuing_officer||null,d.jurisdiction||null,
       d.priority||"medium",limitDate,req.user.id]);
    // Add to timeline
    await pool.query("INSERT INTO gstat_case_timeline(id,case_id,event_type,event_date,description,created_by) VALUES($1,$2,'case_opened',$3,'Case opened in GSTAT AI',$4)",
      [uuid(),id,new Date().toISOString().split("T")[0],req.user.id]);
    const saved=await pool.query("SELECT * FROM gstat_cases WHERE id=$1",[id]);
    res.status(201).json({success:true,case:saved.rows[0]});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.put("/api/cases/:id",auth,async(req,res)=>{
  try{
    const d=req.body;
    const demandTotal=(parseFloat(d.demand_tax)||0)+(parseFloat(d.demand_interest)||0)+(parseFloat(d.demand_penalty)||0);
    const limitDate=d.limitation_date||calcLimitationDate(d.order_date,d.forum);
    await pool.query(`UPDATE gstat_cases SET
      forum=$1,order_ref_no=$2,order_date=$3,order_type=$4,section_invoked=$5,
      demand_tax=$6,demand_interest=$7,demand_penalty=$8,demand_total=$9,
      tax_period=$10,issuing_officer=$11,jurisdiction=$12,priority=$13,
      status=$14,limitation_date=$15,next_hearing_date=$16,outcome=$17,updated_at=NOW()
      WHERE id=$18 AND user_id=$19`,
      [d.forum||null,d.order_ref_no||null,d.order_date||null,d.order_type||null,d.section_invoked||null,
       parseFloat(d.demand_tax)||0,parseFloat(d.demand_interest)||0,parseFloat(d.demand_penalty)||0,demandTotal,
       d.tax_period||null,d.issuing_officer||null,d.jurisdiction||null,d.priority||"medium",
       d.status||"new",limitDate,d.next_hearing_date||null,d.outcome||null,
       req.params.id,req.user.id]);
    res.json({success:true,message:"Case updated"});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.delete("/api/cases/:id",auth,async(req,res)=>{
  try{
    await pool.query("DELETE FROM gstat_hearings WHERE case_id=$1",[req.params.id]);
    await pool.query("DELETE FROM gstat_case_timeline WHERE case_id=$1",[req.params.id]);
    await pool.query("DELETE FROM gstat_documents WHERE case_id=$1",[req.params.id]);
    await pool.query("DELETE FROM gstat_appeals WHERE case_id=$1",[req.params.id]);
    await pool.query("DELETE FROM gstat_cases WHERE id=$1 AND user_id=$2",[req.params.id,req.user.id]);
    res.json({success:true});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Hearings ──
app.post("/api/cases/:id/hearings",auth,async(req,res)=>{
  try{
    const{hearing_date,forum,notes,outcome,next_date}=req.body;
    if(!hearing_date)return res.status(400).json({success:false,message:"Hearing date required"});
    const hid=uuid();
    await pool.query("INSERT INTO gstat_hearings(id,case_id,hearing_date,forum,notes,outcome,next_date) VALUES($1,$2,$3,$4,$5,$6,$7)",
      [hid,req.params.id,hearing_date,forum||null,notes||null,outcome||null,next_date||null]);
    if(next_date)await pool.query("UPDATE gstat_cases SET next_hearing_date=$1,updated_at=NOW() WHERE id=$2",[next_date,req.params.id]);
    await pool.query("INSERT INTO gstat_case_timeline(id,case_id,event_type,event_date,description,created_by) VALUES($1,$2,'hearing',$3,$4,$5)",
      [uuid(),req.params.id,hearing_date,`Hearing at ${forum||"court"}${outcome?` — ${outcome}`:""}`,req.user.id]);
    res.json({success:true,id:hid});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ── Dashboard stats ──
app.get("/api/dashboard",auth,async(req,res)=>{
  try{
    const uid=req.user.id;
    const [totalClients,totalCases,openCases,criticalCases,filedCases,totalDemand,recentCases,upcomingHearings]=await Promise.all([
      pool.query("SELECT COUNT(*) FROM gstat_clients WHERE user_id=$1",[uid]),
      pool.query("SELECT COUNT(*) FROM gstat_cases WHERE user_id=$1",[uid]),
      pool.query("SELECT COUNT(*) FROM gstat_cases WHERE user_id=$1 AND status NOT IN ('filed','decided','closed')",[uid]),
      pool.query("SELECT COUNT(*) FROM gstat_cases WHERE user_id=$1 AND limitation_date<=CURRENT_DATE+INTERVAL '7 days' AND status NOT IN ('filed','decided','closed')",[uid]),
      pool.query("SELECT COUNT(*) FROM gstat_cases WHERE user_id=$1 AND status='filed'",[uid]),
      pool.query("SELECT COALESCE(SUM(demand_total),0) as total FROM gstat_cases WHERE user_id=$1",[uid]),
      pool.query(`SELECT ca.id,ca.case_number,ca.status,ca.limitation_date,ca.demand_total,cl.legal_name as client_name
        FROM gstat_cases ca JOIN gstat_clients cl ON ca.client_id=cl.id
        WHERE ca.user_id=$1 ORDER BY ca.created_at DESC LIMIT 5`,[uid]),
      pool.query(`SELECT h.hearing_date,h.forum,ca.case_number,cl.legal_name as client_name
        FROM gstat_hearings h JOIN gstat_cases ca ON h.case_id=ca.id
        JOIN gstat_clients cl ON ca.client_id=cl.id
        WHERE ca.user_id=$1 AND h.hearing_date>=CURRENT_DATE ORDER BY h.hearing_date ASC LIMIT 5`,[uid]),
    ]);
    res.json({success:true,stats:{
      total_clients:parseInt(totalClients.rows[0].count),
      total_cases:parseInt(totalCases.rows[0].count),
      open_cases:parseInt(openCases.rows[0].count),
      critical_deadline_cases:parseInt(criticalCases.rows[0].count),
      filed_cases:parseInt(filedCases.rows[0].count),
      total_demand:parseFloat(totalDemand.rows[0].total),
    },recent_cases:recentCases.rows,upcoming_hearings:upcomingHearings.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ══════════════════════════════════════════════════════════════════════════════
// DOCUMENT MANAGEMENT — Upload, OCR, Download
// ══════════════════════════════════════════════════════════════════════════════

app.post("/api/documents/upload",auth,upload.single("file"),async(req,res)=>{
  try{
    if(!req.file)return res.status(400).json({success:false,message:"File required"});
    const{case_id,doc_category="other"}=req.body;
    let extractedText="";let ocrConfidence=0;

    if(req.file.mimetype==="application/pdf"){
      try{
        const pp=require("pdf-parse");
        const data=await pp(req.file.buffer,{max:0});
        extractedText=(data.text||"").replace(/\x00/g,"").trim();
        ocrConfidence=extractedText.length>100?0.95:extractedText.length>20?0.6:0.2;
        if(extractedText.length<20){
          // Try again with different options
          try{const data2=await pp(req.file.buffer,{pagerender:null});extractedText=(data2.text||"").trim();}catch(e2){}
        }
      }catch(e){
        console.log("PDF parse warning:",e.message);
        // Return helpful error but don't block upload
        extractedText="";ocrConfidence=0;
      }
    }else if(req.file.mimetype.startsWith("image/")){
      // Image — use Groq vision to extract text
      if(GROQ_KEY){
        try{
          const b64=req.file.buffer.toString("base64");
          const reply=await groqChat({
            model:"meta-llama/llama-4-scout-17b-16e-instruct",
            messages:[{role:"user",content:[
              {type:"text",text:"Read ALL text visible in this document image. Return the complete extracted text only, preserving structure as much as possible."},
              {type:"image_url",image_url:{url:`data:${req.file.mimetype};base64,${b64}`}}
            ]}],
            temperature:0.05,max_tokens:3000
          });
          extractedText=reply;
          ocrConfidence=0.85;
        }catch(e){console.log("Vision OCR warning:",e.message);}
      }
    }

    // Auto-detect document category from extracted text if not provided
    let autoCat=doc_category;
    if(doc_category==="other"&&extractedText){
      const t=extractedText.toUpperCase();
      if(t.includes("SHOW CAUSE"))autoCat="scn";
      else if(t.includes("ORDER-IN-ORIGINAL")||t.includes("OIO"))autoCat="impugned_order";
      else if(t.includes("DRC-07")||t.includes("FORM GST DRC"))autoCat="impugned_order";
      else if(t.includes("GSTAT")||t.includes("APPELLATE TRIBUNAL"))autoCat="court_order";
      else if(t.includes("HIGH COURT"))autoCat="court_order";
    }

    const id=uuid();
    await pool.query(`INSERT INTO gstat_documents
      (id,user_id,case_id,file_name,file_type,file_size,doc_category,extracted_text,ocr_confidence,file_data)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
      [id,req.user.id,case_id||null,req.file.originalname,req.file.mimetype,
       req.file.size,autoCat,extractedText||null,ocrConfidence,req.file.buffer]);

    // Add to case timeline if case_id provided
    if(case_id){
      await pool.query("INSERT INTO gstat_case_timeline(id,case_id,event_type,event_date,description,created_by) VALUES($1,$2,'document_uploaded',CURRENT_DATE,$3,$4)",
        [uuid(),case_id,`Uploaded: ${req.file.originalname} (${autoCat})`,req.user.id]);
      // Auto-update case status
      await pool.query("UPDATE gstat_cases SET status=CASE WHEN status='new' THEN 'documents_uploaded' ELSE status END,updated_at=NOW() WHERE id=$1",[case_id]);
    }

    res.json({success:true,id,doc_category:autoCat,extracted_text:extractedText,
      text_length:extractedText.length,ocr_confidence:ocrConfidence,
      message:`✅ Uploaded${extractedText.length>0?` and extracted ${extractedText.length} characters`:""}`});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.get("/api/documents",auth,async(req,res)=>{
  try{
    const{case_id,doc_category}=req.query;
    let q="SELECT id,file_name,file_type,file_size,doc_category,ocr_confidence,case_id,created_at FROM gstat_documents WHERE user_id=$1";
    const p=[req.user.id];
    if(case_id){q+=` AND case_id=$${p.length+1}`;p.push(case_id);}
    if(doc_category){q+=` AND doc_category=$${p.length+1}`;p.push(doc_category);}
    q+=" ORDER BY created_at DESC";
    const r=await pool.query(q,p);
    res.json({success:true,documents:r.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.get("/api/documents/:id/text",auth,async(req,res)=>{
  try{
    const r=await pool.query("SELECT id,file_name,doc_category,extracted_text,ocr_confidence FROM gstat_documents WHERE id=$1 AND user_id=$2",[req.params.id,req.user.id]);
    if(!r.rows[0])return res.status(404).json({success:false,message:"Document not found"});
    res.json({success:true,...r.rows[0]});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.get("/api/documents/:id/download",auth,async(req,res)=>{
  try{
    const r=await pool.query("SELECT * FROM gstat_documents WHERE id=$1 AND user_id=$2",[req.params.id,req.user.id]);
    if(!r.rows[0]||!r.rows[0].file_data)return res.status(404).json({success:false,message:"File not found"});
    res.setHeader("Content-Type",r.rows[0].file_type||"application/octet-stream");
    res.setHeader("Content-Disposition",`attachment; filename="${r.rows[0].file_name}"`);
    res.send(r.rows[0].file_data);
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.delete("/api/documents/:id",auth,async(req,res)=>{
  try{await pool.query("DELETE FROM gstat_documents WHERE id=$1 AND user_id=$2",[req.params.id,req.user.id]);res.json({success:true});}
  catch(e){res.status(500).json({success:false,message:e.message});}
});

// ══════════════════════════════════════════════════════════════════════════════
// LEGAL LIBRARY — Global (admin write) + User uploads (own use)
// ══════════════════════════════════════════════════════════════════════════════

// Extract legal keywords for search matching
function extractKeywords(text){
  const kw=new Set();const t=(text||"").toUpperCase();
  for(const m of t.matchAll(/\b(?:SECTION|SEC\.?)\s*(\d+[A-Z]?(?:\([^)]+\))*)/g))kw.add(`SEC-${m[1]}`);
  for(const m of t.matchAll(/\bRULE\s*(\d+[A-Z]?)/g))kw.add(`RULE-${m[1]}`);
  for(const m of t.matchAll(/CIRCULAR\s*(?:NO\.?\s*)?(\d+[\/\d]*)/gi))kw.add(`CIR-${m[1]}`);
  for(const m of t.matchAll(/NOTIFICATION\s*(?:NO\.?\s*)?(\d+\/\d+)/gi))kw.add(`NOTIF-${m[1]}`);
  const topics=["ITC","INPUT TAX CREDIT","E-WAY BILL","RECONCILIATION","MISMATCH","LATE FEE","INTEREST",
    "PENALTY","REVERSE CHARGE","RCM","REFUND","CANCELLATION","REGISTRATION","SCN","SHOW CAUSE",
    "ASSESSMENT","AUDIT","DEMAND","FRAUD","SUPPRESSION","ANNUAL RETURN","COMPOSITION","LIMITATION",
    "TIME BARRED","NATURAL JUSTICE","OPPORTUNITY OF HEARING","SECTION 73","SECTION 74","SECTION 16",
    "SECTION 17","RULE 36","RULE 42","RULE 89","ZERO RATED","EXPORT","SEZ","IGST"];
  for(const top of topics)if(t.includes(top))kw.add(top.replace(/\s+/g,"_"));
  return[...kw];
}

async function searchLibrary(userId,text,limit=20){
  const kw=extractKeywords(text);
  if(kw.length===0){
    // fallback: basic text search
    const r=await pool.query(
      "SELECT * FROM gstat_legal_refs WHERE (is_global=TRUE OR uploaded_by=$1) ORDER BY created_at DESC LIMIT $2",
      [userId,limit]);
    return r.rows.map(r=>({...r,score:1}));
  }
  // Get all accessible refs and score them
  const all=await pool.query(
    "SELECT * FROM gstat_legal_refs WHERE is_global=TRUE OR uploaded_by=$1",[userId]);
  return all.rows.map(r=>{
    const hay=`${r.title} ${r.reference_no||""} ${r.tags||""} ${r.keywords||""} ${r.full_text||""}`.toUpperCase();
    let score=0;
    for(const k of kw)if(hay.includes(k.replace(/_/g," ")))score++;
    // Boost case law and HC/SC orders
    if(r.ref_type==="sc_order")score+=3;
    if(r.ref_type==="hc_order")score+=2;
    if(r.ref_type==="gstat_order")score+=1;
    return{...r,score};
  }).filter(r=>r.score>0).sort((a,b)=>b.score-a.score).slice(0,limit);
}

// Get all refs (paginated, with search)
app.get("/api/legal-refs",auth,async(req,res)=>{
  try{
    const{search="",ref_type,page=1,limit=50}=req.query;
    const offset=(parseInt(page)-1)*parseInt(limit);
    let q=`SELECT id,ref_type,act_name,reference_no,title,court_name,case_citation,case_date,
      jurisdiction,tags,is_global,uploaded_by,LENGTH(full_text) as text_length,created_at
      FROM gstat_legal_refs WHERE (is_global=TRUE OR uploaded_by=$1)`;
    const p=[req.user.id];
    if(ref_type){q+=` AND ref_type=$${p.length+1}`;p.push(ref_type);}
    if(search){q+=` AND (title ILIKE $${p.length+1} OR reference_no ILIKE $${p.length+1} OR tags ILIKE $${p.length+1} OR full_text ILIKE $${p.length+1})`;p.push(`%${search}%`);}
    const countQ=q.replace(/^SELECT .+? FROM/,"SELECT COUNT(*) FROM");
    const total=await pool.query(countQ,p);
    q+=` ORDER BY created_at DESC LIMIT $${p.length+1} OFFSET $${p.length+2}`;
    p.push(parseInt(limit),offset);
    const r=await pool.query(q,p);
    res.json({success:true,refs:r.rows,total:parseInt(total.rows[0].count),
      is_admin:!!req.user.is_admin});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.get("/api/legal-refs/:id",auth,async(req,res)=>{
  try{
    const r=await pool.query("SELECT * FROM gstat_legal_refs WHERE id=$1 AND (is_global=TRUE OR uploaded_by=$2)",[req.params.id,req.user.id]);
    if(!r.rows[0])return res.status(404).json({success:false,message:"Not found"});
    res.json({success:true,ref:r.rows[0]});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// Add ref (text paste) — admin for global, any user for own uploads
app.post("/api/legal-refs",auth,async(req,res)=>{
  try{
    const d=req.body;
    if(!d.ref_type||!d.title||!d.full_text)return res.status(400).json({success:false,message:"Type, title and text required"});
    // Only admin can add global refs
    const isGlobal=!!req.user.is_admin&&d.is_global!==false;
    const kw=extractKeywords(d.full_text).join(",");
    const id=uuid();
    await pool.query(`INSERT INTO gstat_legal_refs
      (id,uploaded_by,is_global,ref_type,act_name,reference_no,title,full_text,
       court_name,case_citation,case_date,jurisdiction,tags,keywords)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
      [id,req.user.id,isGlobal,d.ref_type,d.act_name||null,d.reference_no||null,d.title,d.full_text,
       d.court_name||null,d.case_citation||null,d.case_date||null,d.jurisdiction||null,
       d.tags||null,kw]);
    res.json({success:true,id,is_global:isGlobal});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// Upload PDF ref — admin for global, any user for own
app.post("/api/legal-refs/upload",auth,upload.single("file"),async(req,res)=>{
  try{
    if(!req.file)return res.status(400).json({success:false,message:"File required"});
    const d=req.body;
    if(!d.ref_type||!d.title)return res.status(400).json({success:false,message:"Type and title required"});
    let text="";
    try{
      const pp=require("pdf-parse");
      const data=await pp(req.file.buffer,{max:0});
      text=(data.text||"").replace(/\x00/g,"").trim();
      // If first attempt gives little text, try alternate
      if(text.length<50){
        try{const d2=await pp(req.file.buffer,{pagerender:null});const t2=(d2.text||"").trim();if(t2.length>text.length)text=t2;}catch(e2){}
      }
    }catch(e){
      console.log("Legal ref PDF parse error:",e.message);
      return res.status(400).json({success:false,message:"Could not extract text from this PDF. Possible reasons: (1) Scanned image PDF — please paste text manually, (2) Password protected PDF — remove password first, (3) Corrupted file — try re-downloading. Error: "+e.message.substring(0,100)});
    }
    if(!text||text.length<30)return res.status(400).json({success:false,message:"This appears to be a scanned/image PDF — text extraction not possible automatically. Please: (1) Use Google Drive to open the PDF and copy text, OR (2) Use the 'Paste Text' option instead of PDF upload."});
    const isGlobal=!!req.user.is_admin&&d.is_global!=="false";
    const kw=extractKeywords(text).join(",");
    const id=uuid();
    await pool.query(`INSERT INTO gstat_legal_refs
      (id,uploaded_by,is_global,ref_type,act_name,reference_no,title,full_text,
       court_name,case_citation,case_date,jurisdiction,tags,keywords)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
      [id,req.user.id,isGlobal,d.ref_type,d.act_name||null,d.reference_no||null,d.title,text,
       d.court_name||null,d.case_citation||null,d.case_date||null,d.jurisdiction||null,
       d.tags||null,kw]);
    res.json({success:true,id,is_global:isGlobal,extracted_length:text.length,
      message:`✅ Extracted ${text.length.toLocaleString()} characters and saved`});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// Edit existing legal reference
app.put("/api/legal-refs/:id",auth,async(req,res)=>{
  try{
    const r=await pool.query("SELECT uploaded_by,is_global FROM gstat_legal_refs WHERE id=$1",[req.params.id]);
    if(!r.rows[0])return res.status(404).json({success:false,message:"Not found"});
    if(r.rows[0].is_global&&!req.user.is_admin)
      return res.status(403).json({success:false,message:"Only admin can edit global references"});
    if(!r.rows[0].is_global&&r.rows[0].uploaded_by!==req.user.id)
      return res.status(403).json({success:false,message:"You can only edit your own references"});
    const d=req.body;
    if(!d.title||!d.full_text)return res.status(400).json({success:false,message:"Title and text required"});
    const kw=extractKeywords(d.full_text).join(",");
    await pool.query(`UPDATE gstat_legal_refs SET
      ref_type=$1,act_name=$2,reference_no=$3,title=$4,full_text=$5,
      court_name=$6,case_citation=$7,case_date=$8,jurisdiction=$9,tags=$10,keywords=$11
      WHERE id=$12`,
      [d.ref_type||"user_upload",d.act_name||null,d.reference_no||null,d.title,d.full_text,
       d.court_name||null,d.case_citation||null,d.case_date||null,d.jurisdiction||null,
       d.tags||null,kw,req.params.id]);
    res.json({success:true,message:"Reference updated"});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.delete("/api/legal-refs/:id",auth,async(req,res)=>{
  try{
    const r=await pool.query("SELECT uploaded_by,is_global FROM gstat_legal_refs WHERE id=$1",[req.params.id]);
    if(!r.rows[0])return res.status(404).json({success:false,message:"Not found"});
    if(r.rows[0].is_global&&!req.user.is_admin)
      return res.status(403).json({success:false,message:"Only admin can delete global references"});
    if(!r.rows[0].is_global&&r.rows[0].uploaded_by!==req.user.id)
      return res.status(403).json({success:false,message:"You can only delete your own references"});
    await pool.query("DELETE FROM gstat_legal_refs WHERE id=$1",[req.params.id]);
    res.json({success:true});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ══════════════════════════════════════════════════════════════════════════════
// APPEAL DRAFTING — Scan Order, Generate AI Draft (grounded), Download
// ══════════════════════════════════════════════════════════════════════════════

app.get("/api/appeals",auth,async(req,res)=>{
  try{
    const{case_id}=req.query;
    let q=`SELECT a.*,ca.case_number,cl.legal_name as client_name
      FROM gstat_appeals a
      JOIN gstat_cases ca ON a.case_id=ca.id
      JOIN gstat_clients cl ON ca.client_id=cl.id
      WHERE a.user_id=$1`;
    const p=[req.user.id];
    if(case_id){q+=` AND a.case_id=$${p.length+1}`;p.push(case_id);}
    q+=" ORDER BY a.created_at DESC";
    const r=await pool.query(q,p);
    res.json({success:true,appeals:r.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.get("/api/appeals/:id",auth,async(req,res)=>{
  try{
    const r=await pool.query(`SELECT a.*,ca.case_number,cl.legal_name as client_name,cl.primary_gstin,cl.state
      FROM gstat_appeals a
      JOIN gstat_cases ca ON a.case_id=ca.id
      JOIN gstat_clients cl ON ca.client_id=cl.id
      WHERE a.id=$1 AND a.user_id=$2`,[req.params.id,req.user.id]);
    if(!r.rows[0])return res.status(404).json({success:false,message:"Appeal not found"});
    res.json({success:true,appeal:r.rows[0]});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.post("/api/appeals",auth,async(req,res)=>{
  try{
    const d=req.body;
    if(!d.case_id)return res.status(400).json({success:false,message:"case_id required"});
    // Verify case belongs to user
    const c=await pool.query("SELECT id FROM gstat_cases WHERE id=$1 AND user_id=$2",[d.case_id,req.user.id]);
    if(!c.rows[0])return res.status(404).json({success:false,message:"Case not found"});
    const id=uuid();
    await pool.query(`INSERT INTO gstat_appeals
      (id,user_id,case_id,appeal_to,order_ref_no,order_date,order_type,section_invoked,
       demand_amount,tax_period,issuing_officer,jurisdiction,facts_summary,
       grounds,delay_days,condonation_reason,prayer,annexures)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
      [id,req.user.id,d.case_id,d.appeal_to||"GSTAT",d.order_ref_no||null,
       d.order_date||null,d.order_type||null,d.section_invoked||null,
       parseFloat(d.demand_amount)||0,d.tax_period||null,
       d.issuing_officer||null,d.jurisdiction||null,d.facts_summary||null,
       JSON.stringify(d.grounds||[]),parseInt(d.delay_days)||0,
       d.condonation_reason||null,d.prayer||null,JSON.stringify(d.annexures||[])]);
    // Update case status
    await pool.query("UPDATE gstat_cases SET status='draft_generated',updated_at=NOW() WHERE id=$1 AND status NOT IN ('filed','decided','closed')",[d.case_id]);
    const saved=await pool.query("SELECT * FROM gstat_appeals WHERE id=$1",[id]);
    res.status(201).json({success:true,appeal:saved.rows[0]});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.put("/api/appeals/:id",auth,async(req,res)=>{
  try{
    const d=req.body;
    await pool.query(`UPDATE gstat_appeals SET
      appeal_to=$1,order_ref_no=$2,order_date=$3,order_type=$4,section_invoked=$5,
      demand_amount=$6,tax_period=$7,issuing_officer=$8,jurisdiction=$9,
      facts_summary=$10,grounds=$11,delay_days=$12,condonation_reason=$13,
      prayer=$14,annexures=$15,status=$16,ai_draft=$17,updated_at=NOW()
      WHERE id=$18 AND user_id=$19`,
      [d.appeal_to||"GSTAT",d.order_ref_no||null,d.order_date||null,d.order_type||null,
       d.section_invoked||null,parseFloat(d.demand_amount)||0,d.tax_period||null,
       d.issuing_officer||null,d.jurisdiction||null,d.facts_summary||null,
       JSON.stringify(d.grounds||[]),parseInt(d.delay_days)||0,d.condonation_reason||null,
       d.prayer||null,JSON.stringify(d.annexures||[]),d.status||"draft",
       d.ai_draft||null,req.params.id,req.user.id]);
    res.json({success:true,message:"Appeal saved"});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// Step 1: Scan uploaded order (PDF or image)
app.post("/api/appeals/:id/scan-order",auth,upload.single("file"),async(req,res)=>{
  try{
    if(!req.file)return res.status(400).json({success:false,message:"File required"});
    let text="";
    if(req.file.mimetype==="application/pdf"){
      try{const pp=require("pdf-parse");const d=await pp(req.file.buffer);text=d.text||"";}catch(e){}
    }
    let summary=null;
    const inputText=text.trim().length>30?text.substring(0,5000):null;
    const messages=req.file.mimetype.startsWith("image/")||!inputText?[{role:"user",content:[
      {type:"text",text:`This is a GST order/notice. Extract ALL text and return ONLY this JSON:
{"gstin":"","taxpayer_name":"","order_ref_no":"","order_date":"YYYY-MM-DD","order_type":"","section_invoked":"","tax_period":"","demand_amount":0,"demand_interest":0,"demand_penalty":0,"issuing_officer":"","jurisdiction":"","grounds_of_demand":["..."],"full_text":"all visible text"}`},
      {type:"image_url",image_url:{url:`data:${req.file.mimetype};base64,${req.file.buffer.toString("base64")}`}}
    ]}]:[{role:"system",content:`Extract structured details from this GST order text. Return ONLY JSON:
{"gstin":"","taxpayer_name":"","order_ref_no":"","order_date":"YYYY-MM-DD","order_type":"","section_invoked":"","tax_period":"","demand_amount":0,"demand_interest":0,"demand_penalty":0,"issuing_officer":"","jurisdiction":"","grounds_of_demand":["..."]}`},
    {role:"user",content:inputText}];
    const reply=await groqChat({model:"llama-3.1-8b-instant",messages,temperature:0.05,max_tokens:1500});
    const m=reply.match(/\{[\s\S]*\}/);
    if(m){try{summary=JSON.parse(m[0]);if(summary.full_text)text=summary.full_text;}catch(e){}}
    await pool.query("UPDATE gstat_appeals SET order_text=$1,updated_at=NOW() WHERE id=$2 AND user_id=$3",[text,req.params.id,req.user.id]);
    // Auto-upload as document too
    if(text.length>0){
      await pool.query(`INSERT INTO gstat_documents(id,user_id,case_id,file_name,file_type,file_size,doc_category,extracted_text,ocr_confidence,file_data)
        SELECT $1,$2,case_id,$3,$4,$5,'impugned_order',$6,0.9,$7 FROM gstat_appeals WHERE id=$8`,
        [uuid(),req.user.id,req.file.originalname,req.file.mimetype,req.file.size,text,req.file.buffer,req.params.id]);
    }
    res.json({success:true,summary,extracted_text:text,message:`✅ Scanned — ${text.length} chars extracted`});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// Step 2: Generate full appeal draft (grounded in Legal Library)
app.post("/api/appeals/:id/generate-draft",auth,async(req,res)=>{
  try{
    const r=await pool.query(`SELECT a.*,cl.legal_name,cl.primary_gstin,cl.state,cl.constitution_type
      FROM gstat_appeals a
      JOIN gstat_cases ca ON a.case_id=ca.id
      JOIN gstat_clients cl ON ca.client_id=cl.id
      WHERE a.id=$1 AND a.user_id=$2`,[req.params.id,req.user.id]);
    const appeal=r.rows[0];
    if(!appeal)return res.status(404).json({success:false,message:"Appeal not found"});

    const searchText=[
      appeal.section_invoked||"",appeal.order_type||"",
      appeal.facts_summary||"",
      (appeal.grounds||[]).map(g=>`${g.heading||""} ${g.text||""}`).join(" "),
      appeal.order_text?.substring(0,500)||""
    ].filter(Boolean).join(" ");

    const matches=await searchLibrary(req.user.id,searchText,20);

    const refBlock=matches.length>0
      ?`TOTAL: ${matches.length} references available\n\n`+matches.map((ref,i)=>{
        const isCase=["hc_order","sc_order","gstat_order","aar"].includes(ref.ref_type);
        const hdr=isCase
          ?`[REF-${i+1}] ${ref.ref_type.toUpperCase().replace("_"," ")}: ${ref.title}\n  Court/Forum: ${ref.court_name||"—"}\n  Citation: ${ref.case_citation||"—"}\n  Date: ${ref.case_date||"—"}${ref.jurisdiction?"\n  Jurisdiction: "+ref.jurisdiction:""}`
          :`[REF-${i+1}] ${ref.ref_type.toUpperCase().replace("_"," ")}: ${ref.act_name||""} ${ref.reference_no||""}\n  Title: ${ref.title}`;
        const textLen=i<5?2500:i<10?1500:700;
        return`${hdr}\n${"─".repeat(50)}\n${(ref.full_text||"").substring(0,textLen)}`;
      }).join("\n\n")
      :"⚠ LEGAL LIBRARY IS EMPTY — No references available to cite.";

    const systemPrompt=matches.length>0
      ?`You are India's most experienced GST Advocate before the ${appeal.appeal_to||"GSTAT / Appellate Authority"}.

ABSOLUTE RULES — STRICTLY ENFORCED:
1. You may ONLY cite references that appear in the LEGAL REFERENCES section below using [REF-n] tags.
2. NEVER cite any section, rule, circular, notification, court case, or order from your training memory.
3. Every Ground must have MINIMUM 3-5 [REF-n] citations. More = stronger appeal.
4. For case law, always quote the key holding verbatim from the provided text.
5. For Act sections, quote the exact statutory language from the provided text.

MANDATORY APPEAL STRUCTURE:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
BEFORE THE ${(appeal.appeal_to||"GST APPELLATE TRIBUNAL").toUpperCase()}

IN THE MATTER OF:
[Taxpayer] — Appellant
VERSUS
Union of India / [Officer] — Respondent

APPEAL NO.: To be assigned
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
MEMORANDUM OF APPEAL

PART A — PARTICULARS OF IMPUGNED ORDER
PART B — STATEMENT OF FACTS (chronological, 2-4 paragraphs)
PART C — GROUNDS OF APPEAL
  Ground No. 1: [Heading — state the legal issue clearly]
    [2-3 para legal argument]
    References:
      [REF-n] — [Act/Rule/Circular] — [Key provision quoted]
      [REF-n] — [Case Name, Citation] — "Key holding quoted"
    
  Ground No. 2: ... (same structure)
  [Continue for ALL grounds]

PART D — DELAY CONDONATION (if applicable)
PART E — PRAYER
PART F — LIST OF DOCUMENTS/ANNEXURES
PART G — VERIFICATION

━━━ INTERNAL USE ONLY — DO NOT FILE ━━━
RISK ANALYSIS:
✅ Strong Grounds: [list]
⚠ Grounds needing evidence: [list]
❌ Weak Grounds: [list]
📋 Missing Documents: [list]
💡 Overall Assessment: High/Medium/Low chance of success

LEGAL REFERENCES (${matches.length} available — cite MAXIMUM):
${refBlock}`
      :`You are drafting a GST appeal. The legal library is EMPTY — no references available.
Write a professional appeal on factual/procedural grounds ONLY.
At the end add: "⚠ IMPORTANT: Legal library is empty. Upload GST Act sections, Rules, CBIC Circulars, High Court and GSTAT orders to the Legal Library for a fully-cited appeal."`;

    const userPrompt=`APPEAL DETAILS:
Forum: ${appeal.appeal_to||"GSTAT"}
Taxpayer: ${appeal.legal_name||"Taxpayer"} (${appeal.constitution_type||""})
GSTIN: ${appeal.primary_gstin||"—"} | State: ${appeal.state||"—"}
Order Ref: ${appeal.order_ref_no||"—"} dated ${appeal.order_date||"—"}
Order Type: ${appeal.order_type||"—"}
Section(s): ${appeal.section_invoked||"—"}
Tax Period: ${appeal.tax_period||"—"}
Demand — Tax: ₹${appeal.demand_amount||0}
Issuing Authority: ${appeal.issuing_officer||"—"}, ${appeal.jurisdiction||"—"}
Delay: ${appeal.delay_days||0} days${appeal.condonation_reason?` | Reason: ${appeal.condonation_reason}`:""}

FACTS:
${appeal.facts_summary||"[Extract from order text]"}

GROUNDS PROVIDED BY CA/ADVOCATE:
${(appeal.grounds||[]).map((g,i)=>`${i+1}. ${g.heading||""}: ${g.text||""}`).join("\n")||"[Identify grounds from order text]"}

PRAYER: ${appeal.prayer||"Set aside the impugned order. Grant full relief."}

ANNEXURES:
${(appeal.annexures||[]).map((a,i)=>`${i+1}. ${a.label}: ${a.description}`).join("\n")||"[List to be added]"}

ORDER TEXT EXTRACTED:
${(appeal.order_text||"").substring(0,2500)}

INSTRUCTION: Draft the complete formal appeal. Every ground MUST have [REF-n] citations. Cite all ${matches.length} relevant references.`;

    // Language preference
    const userLang=await pool.query("SELECT language FROM gstat_users WHERE id=$1",[req.user.id]);
    const lang=userLang.rows[0]?.language||"english";
    const langInstruction=lang==="hindi"?"\n\nIMPORTANT: Draft the entire appeal in HINDI (Devanagari script). Legal terms, section numbers and case citations can remain in English.":
      lang==="hinglish"?"\n\nIMPORTANT: Draft in Hinglish — explanations in Hindi language, legal citations and section numbers in English.":"";
    const draft=await groqChat({
      model:"llama-3.1-8b-instant",
      messages:[{role:"system",content:systemPrompt+langInstruction},{role:"user",content:userPrompt}],
      temperature:0.1,max_tokens:4000
    });

    const refsUsed=matches.map((m,i)=>({
      ref_no:i+1,ref_id:m.id,ref_type:m.ref_type,title:m.title,
      act_name:m.act_name,reference_no:m.reference_no,
      court_name:m.court_name,case_citation:m.case_citation,
      jurisdiction:m.jurisdiction,score:m.score
    }));

    await pool.query("UPDATE gstat_appeals SET ai_draft=$1,references_used=$2,status='draft',updated_at=NOW() WHERE id=$3",
      [draft,JSON.stringify(refsUsed),req.params.id]);

    // Update case status
    await pool.query("UPDATE gstat_cases SET status='draft_generated',updated_at=NOW() WHERE id=$1",
      [appeal.case_id]).catch(()=>{});

    await pool.query("INSERT INTO gstat_case_timeline(id,case_id,event_type,event_date,description,created_by) VALUES($1,$2,'draft_generated',CURRENT_DATE,$3,$4)",
      [uuid(),appeal.case_id,`AI appeal draft generated — ${matches.length} references cited`,req.user.id]);

    res.json({success:true,draft,references_used:refsUsed,
      grounded:matches.length>0,ref_count:matches.length,
      disclaimer:"AI-assisted draft — grounded in your Legal Library only. Must be reviewed by a qualified advocate/CA before filing."});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// Download appeal as Word doc
app.get("/api/appeals/:id/download",auth,async(req,res)=>{
  try{
    const r=await pool.query(`SELECT a.*,ca.case_number,cl.legal_name,cl.primary_gstin,cl.state,cl.address
      FROM gstat_appeals a
      JOIN gstat_cases ca ON a.case_id=ca.id
      JOIN gstat_clients cl ON ca.client_id=cl.id
      WHERE a.id=$1 AND a.user_id=$2`,[req.params.id,req.user.id]);
    const a=r.rows[0];
    if(!a)return res.status(404).json({success:false,message:"Not found"});
    if(!a.ai_draft)return res.status(400).json({success:false,message:"Generate appeal draft first"});

    const refs=typeof a.references_used==="string"?JSON.parse(a.references_used||"[]"):a.references_used||[];
    const bodyHtml=a.ai_draft.split(/\n\n+/).map(p=>`<p style="margin:0 0 10pt;text-align:justify;font-size:12pt;font-family:'Times New Roman',serif;">${p.replace(/\n/g,"<br/>")}</p>`).join("");

    const refsTable=refs.length>0?`
<div style="page-break-before:always;margin-top:30pt;">
<h2 style="text-align:center;font-size:13pt;font-family:'Times New Roman',serif;">TABLE OF REFERENCES CITED</h2>
<table style="width:100%;border-collapse:collapse;font-size:10pt;font-family:'Times New Roman',serif;">
  <tr style="background:#f0f0f0;font-weight:bold;">
    <td style="border:1px solid #000;padding:5pt;width:5%">Ref</td>
    <td style="border:1px solid #000;padding:5pt;width:15%">Type</td>
    <td style="border:1px solid #000;padding:5pt;width:30%">Reference</td>
    <td style="border:1px solid #000;padding:5pt">Title</td>
  </tr>
  ${refs.map(rf=>`<tr>
    <td style="border:1px solid #000;padding:4pt;text-align:center;font-weight:bold">[REF-${rf.ref_no}]</td>
    <td style="border:1px solid #000;padding:4pt">${(rf.ref_type||"").replace(/_/g," ").toUpperCase()}</td>
    <td style="border:1px solid #000;padding:4pt">${["hc_order","sc_order","gstat_order","aar"].includes(rf.ref_type)?`${rf.case_citation||""}<br/>${rf.court_name||""}${rf.jurisdiction?" ("+rf.jurisdiction+")":""}`:
      `${rf.act_name||""} ${rf.reference_no||""}`}</td>
    <td style="border:1px solid #000;padding:4pt">${rf.title||""}</td>
  </tr>`).join("")}
</table></div>`:"";

    const html=`<html xmlns:o='urn:schemas-microsoft-com:office:office' xmlns:w='urn:schemas-microsoft-com:office:word'>
<head><meta charset="UTF-8"><title>Appeal — ${a.order_ref_no||a.case_number}</title>
<style>
  body{font-family:'Times New Roman',serif;font-size:12pt;margin:1in;color:#000;line-height:1.5}
  h1,h2,h3{font-family:'Times New Roman',serif}
</style></head><body>
<div style="text-align:center;border:2px solid #000;padding:10pt;margin-bottom:20pt;">
  <b style="font-size:14pt;">BEFORE THE ${(a.appeal_to||"GST APPELLATE AUTHORITY").toUpperCase()}</b><br/><br/>
  <span style="font-size:11pt;">APPEAL AGAINST: ${a.order_type||"Order"} No. ${a.order_ref_no||"—"} dated ${a.order_date||"—"}</span><br/>
  <span style="font-size:11pt;">Case No.: ${a.case_number}</span>
</div>
<p style="text-align:center;font-size:13pt;"><b>IN THE MATTER OF:</b></p>
<p style="text-align:center;"><b>${a.legal_name||"[Taxpayer]"}</b> — Appellant<br/>
GSTIN: ${a.primary_gstin||"—"} | ${a.state||""}</p>
<p style="text-align:center;font-style:italic;">VERSUS</p>
<p style="text-align:center;">The Assistant/Deputy/Joint/Additional Commissioner — Respondent</p>
<hr style="border:1px solid #000;margin:15pt 0"/>
<p style="text-align:center;"><b>MEMORANDUM OF APPEAL</b></p>
<table style="width:100%;font-size:11pt;margin-bottom:15pt;border-collapse:collapse;">
  <tr><td style="width:30%;padding:3pt"><b>Demand Amount:</b></td><td>₹${(parseFloat(a.demand_amount)||0).toLocaleString("en-IN")}</td><td style="width:30%;padding:3pt"><b>Tax Period:</b></td><td>${a.tax_period||"—"}</td></tr>
  <tr><td style="padding:3pt"><b>Section(s) Invoked:</b></td><td colspan="3">${a.section_invoked||"—"}</td></tr>
  <tr><td style="padding:3pt"><b>Issuing Authority:</b></td><td colspan="3">${a.issuing_officer||"—"}, ${a.jurisdiction||"—"}</td></tr>
</table>
<hr style="border:1px solid #000;margin:15pt 0"/>
${bodyHtml}
${refsTable}
<div style="margin-top:60pt;page-break-inside:avoid;">
<p><b>VERIFICATION</b></p>
<p>I, the authorised signatory, do hereby verify that the facts stated in this Memorandum of Appeal are true and correct to the best of my knowledge and belief.</p>
<br/><br/>
<table style="width:100%"><tr>
  <td>Dated: _______________</td>
  <td>Place: _______________</td>
  <td>Signature: _______________</td>
</tr></table>
<p>Name: _________________ Designation: _________________ (Authorised Signatory)</p>
</div>
<p style="font-size:8pt;color:#666;margin-top:30pt;border-top:1px solid #ccc;padding-top:6pt;">
  This appeal draft was prepared with AI assistance using only the references in the Legal Library of GSTAT AI.
  All citations are limited to documents uploaded by the user. This draft must be reviewed and approved by a
  qualified advocate/CA before filing. | Generated by GSTAT AI Platform
</p>
</body></html>`;

    res.setHeader("Content-Type","application/msword");
    res.setHeader("Content-Disposition",`attachment; filename="Appeal_${(a.case_number||"draft").replace(/[^a-zA-Z0-9-]/g,"_")}.doc"`);
    res.send(html);
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ══════════════════════════════════════════════════════════════════════════════
// AI RESEARCH & CHAT — Grounded in Legal Library only
// ══════════════════════════════════════════════════════════════════════════════

// Legal research — find references matching a query
app.post("/api/research/search",auth,async(req,res)=>{
  try{
    const{query,mode="keyword",case_id}=req.body;
    if(!query)return res.status(400).json({success:false,message:"Query required"});
    const matches=await searchLibrary(req.user.id,query,15);
    // Save session
    const sid=uuid();
    await pool.query("INSERT INTO gstat_research(id,user_id,case_id,query,search_mode,results) VALUES($1,$2,$3,$4,$5,$6)",
      [sid,req.user.id,case_id||null,query,mode,JSON.stringify(matches.map(m=>({id:m.id,ref_type:m.ref_type,title:m.title,score:m.score})))]);
    res.json({success:true,results:matches,count:matches.length,session_id:sid});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// AI Research — generate a research memo for a query grounded in library
app.post("/api/research/memo",auth,async(req,res)=>{
  try{
    const{query,case_id}=req.body;
    if(!query)return res.status(400).json({success:false,message:"Query required"});
    const matches=await searchLibrary(req.user.id,query,12);
    const refBlock=matches.length>0
      ?matches.map((r,i)=>{
          const isCase=["hc_order","sc_order","gstat_order","aar"].includes(r.ref_type);
          const hdr=isCase
            ?`[REF-${i+1}] ${r.ref_type.replace("_"," ").toUpperCase()}: ${r.title} | ${r.court_name||"—"} | ${r.case_citation||"—"}`
            :`[REF-${i+1}] ${r.ref_type.replace("_"," ").toUpperCase()}: ${r.act_name||""} ${r.reference_no||""} — ${r.title}`;
          return`${hdr}\n${(r.full_text||"").substring(0,1500)}`;
        }).join("\n\n---\n\n")
      :"No matching references found in library.";

    const systemPrompt=`You are a GST legal research assistant. Answer questions ONLY using the references provided below.
RULES:
1. Only cite [REF-n] references from the provided list. Never cite from memory.
2. For every legal point, cite the source [REF-n] immediately after.
3. For case law, quote the key holding from the provided text.
4. If the library doesn't cover the topic: "This specific issue is not covered in the current library. Please upload relevant references."
5. Format: Issue → Analysis with citations → Conclusion with references.

AVAILABLE REFERENCES (${matches.length}):
${refBlock}`;

    const userLangM=await pool.query("SELECT language FROM gstat_users WHERE id=$1",[req.user.id]);
    const langM=userLangM.rows[0]?.language||"english";
    const langNoteM=langM==="hindi"?"\n\nWrite the research memo in HINDI (Devanagari). Legal section numbers and case citations can remain in English.":
      langM==="hinglish"?"\n\nWrite memo in Hinglish — explanations in Hindi, citations and legal terms in English.":"";
    const reply=await groqChat({
      model:"llama-3.1-8b-instant",
      messages:[{role:"system",content:systemPrompt+langNoteM},{role:"user",content:query}],
      temperature:0.1,max_tokens:2000
    });

    res.json({success:true,memo:reply,references_used:matches.map((m,i)=>({ref_no:i+1,...m})),
      grounded:matches.length>0});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// AI Chat — conversational, with library context
app.post("/api/chat",auth,async(req,res)=>{
  try{
    const{messages:history=[],case_id}=req.body;
    if(!history.length)return res.status(400).json({success:false,message:"Messages required"});
    const lastMsg=history[history.length-1]?.content||"";
    const matches=await searchLibrary(req.user.id,lastMsg,10);
    const refContext=matches.length>0
      ?`\n\nRELEVANT LIBRARY REFERENCES (use these if applicable):\n`+
        matches.map((r,i)=>{
          const isCase=["hc_order","sc_order","gstat_order","aar"].includes(r.ref_type);
          return`[REF-${i+1}] ${isCase?`${r.ref_type.toUpperCase()}: ${r.title} (${r.case_citation||"—"})`:
            `${r.ref_type.toUpperCase()}: ${r.act_name||""} ${r.reference_no||""} — ${r.title}`}\n${(r.full_text||"").substring(0,800)}`;
        }).join("\n\n")
      :"";

    const systemMsg=`You are GSTAT AI Assistant, an expert GST litigation advisor.
CRITICAL RULES:
1. Only cite references from the LIBRARY REFERENCES block below (if provided).
2. Never cite any section, rule, circular, case, or order from memory.
3. If the library doesn't have a relevant reference, say so clearly.
4. Keep answers focused, practical, and cite sources with [REF-n] tags.
5. Be conversational but professional.${refContext}`;

    const chatMessages=[{role:"system",content:systemMsg},...history.slice(-10)];
    const userLangC=await pool.query("SELECT language FROM gstat_users WHERE id=$1",[req.user.id]);
    const langC=userLangC.rows[0]?.language||"english";
    const langNoteC=langC==="hindi"?"RESPOND IN HINDI (Devanagari script). Legal terms and citations can be in English.":
      langC==="hinglish"?"Respond in Hinglish — write explanations in Hindi, keep legal terms in English.":"Respond in English.";
    chatMessages[0].content=chatMessages[0].content.replace("Be conversational but professional.",`Be conversational but professional. LANGUAGE: ${langNoteC}`);
    const reply=await groqChat({model:"llama-3.1-8b-instant",messages:chatMessages,temperature:0.2,max_tokens:1500});
    res.json({success:true,reply,references_used:matches.map((m,i)=>({ref_no:i+1,title:m.title,ref_type:m.ref_type}))});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// Research history
app.get("/api/research/history",auth,async(req,res)=>{
  try{
    const r=await pool.query("SELECT id,query,search_mode,created_at FROM gstat_research WHERE user_id=$1 ORDER BY created_at DESC LIMIT 20",[req.user.id]);
    res.json({success:true,history:r.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ══════════════════════════════════════════════════════════════════════════════
// ADMIN PANEL
// ══════════════════════════════════════════════════════════════════════════════

// ── SMTP Test Route — admin only, must be after auth+requireAdmin defined ──
app.post("/api/admin/test-email",auth,requireAdmin,async(req,res)=>{
  try{
    const{to}=req.body;
    if(!to)return res.status(400).json({success:false,message:"To email required"});
    await sendEmail({to,subject:"GSTAT AI — SMTP Test ✅",
      html:`<div style="font-family:Arial;padding:20px;background:#f0fdf4;border:2px solid #0B6623;border-radius:8px">
        <h2 style="color:#0B6623">✅ SMTP is working!</h2>
        <p>Test from GSTAT AI · Host: ${process.env.SMTP_HOST} · User: ${process.env.SMTP_USER}</p>
        <p>Sent at: ${new Date().toLocaleString("en-IN")}</p>
      </div>`});
    res.json({success:true,message:`✅ Test email sent to ${to}. Check inbox!`});
  }catch(e){
    res.status(500).json({success:false,message:"❌ "+e.message,
      hint:"Render → Environment → Check SMTP_HOST, SMTP_USER, SMTP_PASS, SMTP_FROM"});
  }
});
app.get("/api/admin/stats",auth,requireAdmin,async(req,res)=>{
  try{
    const[users,clients,cases,appeals,legalRefs]=await Promise.all([
      pool.query("SELECT COUNT(*) FROM gstat_users"),
      pool.query("SELECT COUNT(*) FROM gstat_clients"),
      pool.query("SELECT COUNT(*) FROM gstat_cases"),
      pool.query("SELECT COUNT(*) FROM gstat_appeals"),
      pool.query("SELECT COUNT(*) FROM gstat_legal_refs"),
    ]);
    const recentUsers=await pool.query("SELECT id,name,email,firm_name,role,plan,created_at,last_active_at,is_suspended FROM gstat_users ORDER BY created_at DESC LIMIT 20");
    res.json({success:true,stats:{
      total_users:parseInt(users.rows[0].count),
      total_clients:parseInt(clients.rows[0].count),
      total_cases:parseInt(cases.rows[0].count),
      total_appeals:parseInt(appeals.rows[0].count),
      total_legal_refs:parseInt(legalRefs.rows[0].count),
    },recent_users:recentUsers.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.post("/api/admin/users/:id/suspend",auth,requireAdmin,async(req,res)=>{
  try{
    const{suspended}=req.body;
    await pool.query("UPDATE gstat_users SET is_suspended=$1 WHERE id=$2",[!!suspended,req.params.id]);
    if(suspended)await pool.query("DELETE FROM gstat_sessions WHERE user_id=$1",[req.params.id]);
    logAudit(req.user.id,suspended?"user_suspended":"user_unsuspended",`target:${req.params.id}`,req);
    res.json({success:true});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.get("/api/admin/audit-logs",auth,requireAdmin,async(req,res)=>{
  try{
    const r=await pool.query(`SELECT al.*,u.name,u.email FROM audit_logs al
      LEFT JOIN gstat_users u ON al.user_id=u.id
      ORDER BY al.created_at DESC LIMIT 100`);
    res.json({success:true,logs:r.rows});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

// ══════════════════════════════════════════════════════════════════════════════
// 404 HANDLER + SERVER START
// ══════════════════════════════════════════════════════════════════════════════
// ══════════════════════════════════════════════════════════════════════════════
// FORGOT PASSWORD — Send OTP to registered email
// ══════════════════════════════════════════════════════════════════════════════
app.post("/api/auth/forgot-password",rateLimiter({max:5,windowMs:60*60*1000}),async(req,res)=>{
  try{
    const{email}=req.body;
    if(!email)return res.status(400).json({success:false,message:"Email address required"});
    const r=await pool.query("SELECT * FROM gstat_users WHERE email=$1",[email.toLowerCase().trim()]);
    // Always return success message to prevent email enumeration attacks
    if(!r.rows[0])return res.json({success:true,message:"If this email is registered, an OTP has been sent to it."});
    const user=r.rows[0];
    if(user.is_suspended)return res.status(403).json({success:false,message:"This account is suspended. Contact admin."});
    const code=generateOTP();
    const otpId=uuid();
    await pool.query("INSERT INTO gstat_otp_codes(id,user_id,code,purpose,expires_at) VALUES($1,$2,$3,'password_reset',NOW()+interval '15 minutes')",
      [otpId,user.id,code]);
    const resetToken=jwt.sign({uid:user.id,otp:otpId,purpose:"password_reset"},JWT,{expiresIn:"15m"});
    await sendEmail({to:user.email,
      subject:"GSTAT AI — Password Reset OTP",
      html:`<div style="font-family:Arial,sans-serif;max-width:520px;margin:auto;padding:0">
        <div style="background:#0B6623;padding:20px 28px;border-radius:8px 8px 0 0;text-align:center">
          <h2 style="color:#fff;margin:0;font-size:22px">GSTAT AI</h2>
          <p style="color:rgba(255,255,255,0.8);margin:4px 0 0;font-size:12px">GST Litigation Platform</p>
        </div>
        <div style="border:1px solid #e2e8f0;border-top:none;border-radius:0 0 8px 8px;padding:28px">
          <p style="color:#1a2b4e;font-size:15px">Hi <b>${user.name}</b>,</p>
          <p style="color:#4a5568;font-size:14px">We received a request to reset your GSTAT AI password. Use the OTP below:</p>
          <div style="background:#fff8f0;border:2px solid #f97316;border-radius:10px;padding:24px;text-align:center;margin:20px 0">
            <p style="color:#9a3412;font-size:12px;margin:0 0 10px;font-weight:700;letter-spacing:1px">PASSWORD RESET OTP</p>
            <div style="font-size:42px;font-weight:900;letter-spacing:12px;color:#ea580c;font-family:monospace">${code}</div>
            <p style="color:#9a3412;font-size:11px;margin:12px 0 0">⏰ Valid for 15 minutes only</p>
          </div>
          <div style="background:#fff1f0;border-left:4px solid #f85149;padding:12px 16px;border-radius:4px;margin:16px 0">
            <p style="color:#c53030;font-size:12px;margin:0">⚠️ If you did not request a password reset, please ignore this email. Your password will not be changed.</p>
          </div>
          <p style="color:#94a3b8;font-size:11px">Do not share this OTP with anyone, including GSTAT AI support staff.</p>
        </div>
      </div>`});
    logAudit(user.id,"forgot_password_otp_sent",`email:${user.email}`,req);
    res.json({success:true,reset_token:resetToken,
      sent_to:user.email.replace(/(.{2}).+(@.+)/,"$1***$2"),
      message:`Password reset OTP sent to ${user.email.replace(/(.{2}).+(@.+)/,"$1***$2")}. Valid for 15 minutes.`});
  }catch(e){
    console.error("Forgot password error:",e.message);
    res.status(500).json({success:false,message:"Could not send reset OTP. "+e.message});
  }
});

// ── Verify Reset OTP + Set New Password ──────────────────────────────────────
app.post("/api/auth/reset-password",rateLimiter({max:10,windowMs:15*60*1000}),async(req,res)=>{
  try{
    const{reset_token,code,new_password}=req.body;
    if(!reset_token||!code||!new_password)
      return res.status(400).json({success:false,message:"Reset token, OTP and new password required"});
    if(new_password.length<8)
      return res.status(400).json({success:false,message:"Password must be at least 8 characters"});
    let payload;
    try{payload=jwt.verify(reset_token,JWT);}
    catch(e){return res.status(401).json({success:false,message:"Reset session expired. Please request a new OTP."});}
    if(payload.purpose!=="password_reset")
      return res.status(400).json({success:false,message:"Invalid reset token"});
    const otpR=await pool.query("SELECT * FROM gstat_otp_codes WHERE id=$1 AND user_id=$2",[payload.otp,payload.uid]);
    const otp=otpR.rows[0];
    if(!otp)return res.status(400).json({success:false,message:"OTP not found. Please request again."});
    if(otp.verified_at)return res.status(400).json({success:false,message:"This OTP has already been used. Request a new one."});
    if(new Date(otp.expires_at)<new Date())return res.status(400).json({success:false,message:"OTP expired. Please request a new one."});
    if(otp.attempts>=5)return res.status(429).json({success:false,message:"Too many wrong attempts. Request a new OTP."});
    if(otp.code!==String(code).trim()){
      await pool.query("UPDATE gstat_otp_codes SET attempts=attempts+1 WHERE id=$1",[otp.id]);
      return res.status(401).json({success:false,message:`Incorrect OTP. ${4-otp.attempts} attempt(s) remaining.`});
    }
    await pool.query("UPDATE gstat_otp_codes SET verified_at=NOW() WHERE id=$1",[otp.id]);
    const hash=await bcrypt.hash(new_password,12);
    await pool.query("UPDATE gstat_users SET password_hash=$1,failed_attempts=0,locked_until=NULL WHERE id=$2",[hash,payload.uid]);
    // Revoke all existing sessions for security
    await pool.query("DELETE FROM gstat_sessions WHERE user_id=$1",[payload.uid]);
    logAudit(payload.uid,"password_reset_success",null,req);
    res.json({success:true,message:"✅ Password reset successfully! Please login with your new password."});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});

app.use((req,res)=>res.status(404).json({success:false,message:`Route ${req.method} ${req.url} not found`}));

// Global error handler
app.use((err,req,res,next)=>{
  console.error("Unhandled error:",err.message);
  res.status(500).json({success:false,message:"Internal server error"});
});

initDB().then(()=>{
  app.listen(PORT,()=>console.log(`✅ GSTAT AI Server running on port ${PORT}`));
}).catch(e=>{
  console.error("❌ DB init failed:",e.message);
  process.exit(1);
});

// ── Bulk import legal references (admin only — for seeding library) ────────────
app.post("/api/legal-refs/bulk-import",auth,requireAdmin,async(req,res)=>{
  try{
    const{refs}=req.body;
    if(!Array.isArray(refs)||refs.length===0)
      return res.status(400).json({success:false,message:"refs array required"});
    let imported=0;const errors=[];
    for(const r of refs){
      try{
        if(!r.ref_type||!r.title||!r.full_text){errors.push(`Skipped: ${r.title||"untitled"} — missing fields`);continue;}
        const kw=extractKeywords(r.full_text).join(",");
        await pool.query(`INSERT INTO gstat_legal_refs
          (id,uploaded_by,is_global,ref_type,act_name,reference_no,title,full_text,tags,keywords)
          VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
          ON CONFLICT DO NOTHING`,
          [require("uuid").v4(),req.user.id,r.is_global!==false,r.ref_type,
           r.act_name||null,r.reference_no||null,r.title,r.full_text,
           r.tags||null,kw]);
        imported++;
      }catch(e){errors.push(`Error: ${r.title} — ${e.message}`);}
    }
    res.json({success:true,imported,errors,message:`✅ Imported ${imported}/${refs.length} references`});
  }catch(e){res.status(500).json({success:false,message:e.message});}
});
