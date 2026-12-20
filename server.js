const express = require('express');
const cors = require('cors');
const multer = require('multer');
const { Pool } = require('pg');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');

const app = express();
app.set('trust proxy', 1);
app.use(cors({ origin: '*', methods: ['GET','POST','OPTIONS'], allowedHeaders: ['Content-Type','Authorization'] }));
app.use(express.json({ limit: '100kb' }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 120, standardHeaders: 'draft-7', legacyHeaders: false }));

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
const ENCRYPTION_KEY_HEX = process.env.DOCUMENT_ENCRYPTION_KEY;

if (!DATABASE_URL) console.warn('WARNING: DATABASE_URL is not configured.');
if (!ADMIN_TOKEN) console.warn('WARNING: ADMIN_TOKEN is not configured; admin endpoints will reject requests.');
if (!ENCRYPTION_KEY_HEX || !/^[a-f0-9]{64}$/i.test(ENCRYPTION_KEY_HEX)) {
  console.warn('WARNING: DOCUMENT_ENCRYPTION_KEY must be 64 hex characters (32 bytes). Upload endpoint will be unavailable.');
}
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSLMODE === 'disable' ? false : { rejectUnauthorized: false }
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 4, fields: 12, fieldSize: 10 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ['image/jpeg','image/png','image/webp','application/pdf'];
    if (!allowed.includes(file.mimetype)) return cb(new Error('Only JPG, PNG, WEBP or PDF documents are accepted.'));
    cb(null, true);
  }
});

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS identity_applications (
      id UUID PRIMARY KEY,
      customer_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      loan_category TEXT NOT NULL CHECK (loan_category IN ('personal','business')),
      loan_purpose TEXT NOT NULL,
      loan_amount TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS identity_documents (
      id BIGSERIAL PRIMARY KEY,
      application_id UUID NOT NULL REFERENCES identity_applications(id) ON DELETE CASCADE,
      document_type TEXT NOT NULL,
      original_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      byte_length INTEGER NOT NULL,
      encrypted_data BYTEA NOT NULL,
      iv BYTEA NOT NULL,
      auth_tag BYTEA NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(application_id, document_type)
    );
    CREATE INDEX IF NOT EXISTS identity_applications_created_idx ON identity_applications(created_at DESC);
  `);
}
function encryptBuffer(buffer) {
  if (!ENCRYPTION_KEY_HEX || !/^[a-f0-9]{64}$/i.test(ENCRYPTION_KEY_HEX)) throw new Error('Document encryption key is not configured.');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY_HEX, 'hex'), iv);
  const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
  return { encrypted, iv, authTag: cipher.getAuthTag() };
}
function decryptBuffer(row) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY_HEX, 'hex'), row.iv);
  decipher.setAuthTag(row.auth_tag);
  return Buffer.concat([decipher.update(row.encrypted_data), decipher.final()]);
}
function requireAdmin(req, res, next) {
  if (!ADMIN_TOKEN) return res.status(503).json({ error: 'Admin access is not configured on the server.' });
  const supplied = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const a = Buffer.from(supplied);
  const b = Buffer.from(ADMIN_TOKEN);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(401).json({ error: 'Unauthorized' });
  next();
}
const requiredPersonal = ['personalIdFront','personalIdBack'];
const requiredBusiness = ['businessIdFront','businessIdBack','businessRegistration','taxClearance'];

app.get('/health', (_req, res) => res.json({ ok: true, service: 'Swift Loan identity API' }));

app.post('/api/identity/applications', upload.any(), async (req, res) => {
  const files = req.files || [];
  let appId;
  try {
    const category = String(req.body.loanCategory || '').toLowerCase();
    const purpose = String(req.body.loanPurpose || '').trim().slice(0, 160);
    const customerName = String(req.body.customerName || '').trim().slice(0, 160);
    const phone = String(req.body.phone || '').trim().slice(0, 40);
    const loanAmount = String(req.body.loanAmount || '').trim().slice(0, 40);
    if (!['personal','business'].includes(category)) return res.status(400).json({ error: 'Choose a valid loan category.' });
    if (!purpose || !customerName || !phone) return res.status(400).json({ error: 'Customer name, phone number and loan purpose are required. Please update your profile and retry.' });
    const required = category === 'business' ? requiredBusiness : requiredPersonal;
    const byName = new Map(files.map(f => [f.fieldname, f]));
    if (files.length !== required.length || required.some(k => !byName.has(k))) {
      return res.status(400).json({ error: 'Upload every required document for the selected loan category.' });
    }
    appId = crypto.randomUUID();
    await pool.query('BEGIN');
    await pool.query(
      `INSERT INTO identity_applications(id, customer_name, phone, loan_category, loan_purpose, loan_amount)
       VALUES($1,$2,$3,$4,$5,$6)`,
      [appId, customerName, phone, category, purpose, loanAmount || null]
    );
    for (const field of required) {
      const file = byName.get(field);
      const { encrypted, iv, authTag } = encryptBuffer(file.buffer);
      await pool.query(
        `INSERT INTO identity_documents(application_id, document_type, original_name, mime_type, byte_length, encrypted_data, iv, auth_tag)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
        [appId, field, file.originalname.slice(0,255), file.mimetype, file.size, encrypted, iv, authTag]
      );
    }
    await pool.query('COMMIT');
    res.status(201).json({ ok: true, applicationId: appId, message: 'Identity documents received securely.' });
  } catch (error) {
    try { await pool.query('ROLLBACK'); } catch (_) {}
    console.error('Identity submission failed:', error.message);
    res.status(500).json({ error: 'Could not save the documents. Please try again later.' });
  }
});

app.get('/api/admin/applications', requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query(`
      SELECT a.id, a.customer_name, a.phone, a.loan_category, a.loan_purpose,
             a.loan_amount, a.status, a.created_at,
             COALESCE(json_agg(json_build_object('type',d.document_type,'name',d.original_name,'mimeType',d.mime_type,'size',d.byte_length))
               FILTER (WHERE d.id IS NOT NULL), '[]'::json) AS documents
      FROM identity_applications a LEFT JOIN identity_documents d ON d.application_id=a.id
      GROUP BY a.id ORDER BY a.created_at DESC LIMIT 500
    `);
    res.json({ applications: result.rows });
  } catch (error) {
    console.error('Admin list failed:', error.message);
    res.status(500).json({ error: 'Unable to load applications.' });
  }
});

app.get('/api/admin/applications/:id/documents/:type', requireAdmin, async (req, res) => {
  const allowed = [...requiredPersonal, ...requiredBusiness];
  if (!allowed.includes(req.params.type)) return res.status(400).json({ error: 'Unknown document type.' });
  try {
    const result = await pool.query(
      'SELECT original_name,mime_type,encrypted_data,iv,auth_tag FROM identity_documents WHERE application_id=$1 AND document_type=$2',
      [req.params.id, req.params.type]
    );
    if (!result.rowCount) return res.status(404).json({ error: 'Document not found.' });
    const row = result.rows[0];
    const data = decryptBuffer(row);
    res.setHeader('Content-Type', row.mime_type);
    res.setHeader('Content-Disposition', `attachment; filename="${row.original_name.replace(/["\\]/g,'_')}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.send(data);
  } catch (error) {
    console.error('Document retrieval failed:', error.message);
    res.status(500).json({ error: 'Unable to retrieve document.' });
  }
});

app.patch('/api/admin/applications/:id/status', requireAdmin, async (req, res) => {
  const allowed = ['pending','under_review','approved','rejected'];
  const status = String(req.body.status || '');
  if (!allowed.includes(status)) return res.status(400).json({ error: 'Invalid status.' });
  try {
    const result = await pool.query('UPDATE identity_applications SET status=$1 WHERE id=$2 RETURNING id,status', [status, req.params.id]);
    if (!result.rowCount) return res.status(404).json({ error: 'Application not found.' });
    res.json({ ok: true, application: result.rows[0] });
  } catch (error) {
    res.status(500).json({ error: 'Unable to update status.' });
  }
});

app.use((err, _req, res, _next) => {
  if (err instanceof multer.MulterError) return res.status(400).json({ error: err.code === 'LIMIT_FILE_SIZE' ? 'Each document must be 8 MB or smaller.' : 'Invalid upload. Check the required documents.' });
  console.error('Request error:', err.message);
  res.status(400).json({ error: err.message || 'Invalid request.' });
});

initializeDatabase()
  .then(() => app.listen(PORT, () => console.log(`Identity API listening on ${PORT}`)))
  .catch(error => { console.error('Database initialization failed:', error); process.exit(1); });
