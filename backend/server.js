require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');

const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '25mb' }));

const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET || 'pixour_super_secret_key_change_me';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'admin@pixour.com';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'PixourAdmin2026!';

// 1. PostgreSQL (Neon) Connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// 2. Backblaze B2 (S3 Compatible) Client
const s3 = new S3Client({
  endpoint: `https://${process.env.B2_ENDPOINT || 's3.us-east-005.backblazeb2.com'}`,
  region: process.env.B2_REGION || 'us-east-005',
  credentials: {
    accessKeyId: process.env.B2_KEY_ID || '',
    secretAccessKey: process.env.B2_APP_KEY || ''
  }
});
const B2_BUCKET = process.env.B2_BUCKET || 'pixour-vault-2026';

// 3. Auto-Initialize Database Tables on Startup
async function initDB() {
  const queries = [
    `CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT DEFAULT 'user',
      plan TEXT DEFAULT 'free',
      plan_expires_at TIMESTAMP,
      created_at TIMESTAMP DEFAULT NOW()
    );`,
    `CREATE TABLE IF NOT EXISTS products (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      slug TEXT UNIQUE,
      category TEXT NOT NULL,
      product_type TEXT DEFAULT 'single',
      bundle_count INTEGER DEFAULT 1,
      access_type TEXT DEFAULT 'premium',
      cover_url TEXT,
      gallery JSONB DEFAULT '[]',
      description_html TEXT DEFAULT '',
      facets JSONB DEFAULT '{}',
      tags JSONB DEFAULT '[]',
      file_key TEXT,
      file_size TEXT,
      downloads INTEGER DEFAULT 0,
      status TEXT DEFAULT 'published',
      created_at TIMESTAMP DEFAULT NOW()
    );`,
    `CREATE TABLE IF NOT EXISTS articles (
      id SERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      slug TEXT UNIQUE,
      cover_url TEXT,
      content_html TEXT,
      category TEXT DEFAULT 'Design',
      status TEXT DEFAULT 'published',
      created_at TIMESTAMP DEFAULT NOW()
    );`,
    `CREATE TABLE IF NOT EXISTS tickets (
      id SERIAL PRIMARY KEY,
      user_email TEXT NOT NULL,
      subject TEXT NOT NULL,
      message TEXT NOT NULL,
      status TEXT DEFAULT 'open',
      replies JSONB DEFAULT '[]',
      created_at TIMESTAMP DEFAULT NOW()
    );`,
    `CREATE TABLE IF NOT EXISTS site_settings (
      key TEXT PRIMARY KEY,
      value JSONB NOT NULL,
      updated_at TIMESTAMP DEFAULT NOW()
    );`,
    `CREATE TABLE IF NOT EXISTS transactions (
      id SERIAL PRIMARY KEY,
      user_email TEXT NOT NULL,
      amount NUMERIC(10,2) DEFAULT 9.99,
      currency TEXT DEFAULT 'USDT',
      tx_hash TEXT,
      status TEXT DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT NOW()
    );`
  ];

  for (const q of queries) {
    await pool.query(q);
  }

  // Ensure default admin exists
  const adminCheck = await pool.query('SELECT id FROM users WHERE email = $1', [ADMIN_EMAIL]);
  if (adminCheck.rows.length === 0) {
    const hash = await bcrypt.hash(ADMIN_PASSWORD, 10);
    await pool.query(
      'INSERT INTO users (name, email, password_hash, role, plan) VALUES ($1, $2, $3, $4, $5)',
      ['Pixour Admin', ADMIN_EMAIL, hash, 'admin', 'premium']
    );
    console.log('Default admin account created:', ADMIN_EMAIL);
  }
  console.log('Database tables verified & ready.');
}

// Middleware: Verify JWT
function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const token = header.split(' ')[1];
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

function adminOnly(req, res, next) {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Admin access required' });
  next();
}

// ================= ROUTES =================

// Health Check
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', database: 'connected', bucket: B2_BUCKET });
  } catch (err) {
    res.status(500).json({ status: 'error', message: err.message });
  }
});

// Auth: Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email, role, plan',
      [name || email.split('@')[0], email.toLowerCase(), hash]
    );
    const user = result.rows[0];
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({ user, token });
  } catch (err) {
    if (err.code === '23505') return res.status(400).json({ error: 'Email already registered' });
    res.status(500).json({ error: err.message });
  }
});

// Auth: Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email.toLowerCase()]);
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const token = jwt.sign({ id: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      user: { id: user.id, name: user.name, email: user.email, role: user.role, plan: user.plan, plan_expires_at: user.plan_expires_at },
      token
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Products: Get All (Public)
app.get('/api/products', async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM products ORDER BY created_at DESC');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Products: Create (Admin)
app.post('/api/products', auth, adminOnly, async (req, res) => {
  try {
    const p = req.body;
    const slug = p.slug || `${(p.title || 'item').toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${Date.now()}`;
    const result = await pool.query(
      `INSERT INTO products (title, slug, category, product_type, bundle_count, access_type, cover_url, gallery, description_html, facets, tags, file_key, file_size, status)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`,
      [
        p.title, slug, p.category || 'Vectors', p.product_type || 'single', p.bundle_count || 1,
        p.access_type || 'premium', p.cover_url || '', JSON.stringify(p.gallery || []),
        p.description_html || '', JSON.stringify(p.facets || {}), JSON.stringify(p.tags || []),
        p.file_key || '', p.file_size || '', p.status || 'published'
      ]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Products: Delete (Admin)
app.delete('/api/products/:id', auth, adminOnly, async (req, res) => {
  try {
    const prod = await pool.query('DELETE FROM products WHERE id = $1 RETURNING file_key', [req.params.id]);
    if (prod.rows[0]?.file_key) {
      await s3.send(new DeleteObjectCommand({ Bucket: B2_BUCKET, Key: prod.rows[0].file_key })).catch(() => {});
    }
    res.json({ deleted: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Backblaze B2: Generate Presigned Upload URL (Admin)
app.post('/api/storage/upload-url', auth, adminOnly, async (req, res) => {
  try {
    const { filename, contentType, folder } = req.body;
    const safeName = `${folder || 'assets'}/${Date.now()}-${filename.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
    const command = new PutObjectCommand({
      Bucket: B2_BUCKET,
      Key: safeName,
      ContentType: contentType || 'application/octet-stream'
    });
    const uploadUrl = await getSignedUrl(s3, command, { expiresIn: 900 }); // 15 min
    res.json({ uploadUrl, fileKey: safeName });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Backblaze B2: Generate Secure Time-Limited Download URL (15 min)
app.get('/api/products/:id/download', auth, async (req, res) => {
  try {
    const prodRes = await pool.query('SELECT * FROM products WHERE id = $1', [req.params.id]);
    const product = prodRes.rows[0];
    if (!product || !product.file_key) return res.status(404).json({ error: 'File not found' });

    if (product.access_type === 'premium' && req.user.role !== 'admin') {
      const userRes = await pool.query('SELECT plan, plan_expires_at FROM users WHERE id = $1', [req.user.id]);
      const u = userRes.rows[0];
      const isActive = u?.plan === 'premium' && (!u.plan_expires_at || new Date(u.plan_expires_at) > new Date());
      if (!isActive) return res.status(403).json({ error: 'Active subscription required' });
    }

    const command = new GetObjectCommand({ Bucket: B2_BUCKET, Key: product.file_key });
    const downloadUrl = await getSignedUrl(s3, command, { expiresIn: 900 });
    await pool.query('UPDATE products SET downloads = downloads + 1 WHERE id = $1', [product.id]);
    res.json({ downloadUrl, expiresIn: 900 });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Site Settings / CMS (Get & Save)
app.get('/api/settings', async (req, res) => {
  try {
    const result = await pool.query('SELECT key, value FROM site_settings');
    const obj = {};
    result.rows.forEach(r => (obj[r.key] = r.value));
    res.json(obj);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/settings', auth, adminOnly, async (req, res) => {
  try {
    const { key, value } = req.body;
    await pool.query(
      `INSERT INTO site_settings (key, value, updated_at) VALUES ($1, $2, NOW())
       ON CONFLICT (key) DO UPDATE SET value = $2, updated_at = NOW()`,
      [key, JSON.stringify(value)]
    );
    res.json({ saved: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Tickets (Create & List)
app.get('/api/tickets', auth, async (req, res) => {
  try {
    const result = req.user.role === 'admin'
      ? await pool.query('SELECT * FROM tickets ORDER BY created_at DESC')
      : await pool.query('SELECT * FROM tickets WHERE user_email = $1 ORDER BY created_at DESC', [req.user.email]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/tickets', auth, async (req, res) => {
  try {
    const { subject, message } = req.body;
    const result = await pool.query(
      'INSERT INTO tickets (user_email, subject, message) VALUES ($1, $2, $3) RETURNING *',
      [req.user.email, subject, message]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Start Server
initDB()
  .then(() => {
    app.listen(PORT, () => console.log(`Pixour Backend running on port ${PORT}`));
  })
  .catch(err => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
