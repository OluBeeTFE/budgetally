import express from 'express';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import Database from 'better-sqlite3';
import path from 'path';
import { fileURLToPath } from 'url';
import os from 'os';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Database setup - use temp directory for Railway
const dbPath = path.join(os.tmpdir(), 'income_allocator.db');
const db = new Database(dbPath);

// Initialize database tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    name TEXT,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS budget_categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    percentage REAL NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS income_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS income_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    amount REAL NOT NULL,
    tax_amount REAL NOT NULL DEFAULT 0,
    tax_type TEXT NOT NULL DEFAULT 'fixed',
    superannuation_amount REAL NOT NULL DEFAULT 0,
    superannuation_type TEXT NOT NULL DEFAULT 'fixed',
    log_date TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id),
    FOREIGN KEY(source_id) REFERENCES income_sources(id)
  );

  CREATE TABLE IF NOT EXISTS category_allocations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    income_log_id INTEGER NOT NULL,
    category_id INTEGER NOT NULL,
    amount REAL NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY(income_log_id) REFERENCES income_logs(id),
    FOREIGN KEY(category_id) REFERENCES budget_categories(id)
  );
`);

// Helper functions
function hashPassword(password) {
  return bcrypt.hashSync(password, 10);
}

function verifyPassword(password, hash) {
  return bcrypt.compareSync(password, hash);
}

// Auth endpoints
app.post('/api/auth/signup', (req, res) => {
  const { email, password, name } = req.body;
  
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password required' });
  }

  try {
    const hashedPassword = hashPassword(password);
    const stmt = db.prepare(`
      INSERT INTO users (email, password, name, created_at)
      VALUES (?, ?, ?, ?)
    `);
    
    const result = stmt.run(email, hashedPassword, name || email, Date.now());
    
    res.json({
      id: result.lastInsertRowid,
      email,
      name: name || email
    });
  } catch (error) {
    if (error.message.includes('UNIQUE')) {
      return res.status(400).json({ error: 'Email already exists' });
    }
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password required' });
  }

  try {
    const stmt = db.prepare('SELECT * FROM users WHERE email = ?');
    const user = stmt.get(email);
    
    if (!user || !verifyPassword(password, user.password)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    res.json({
      id: user.id,
      email: user.email,
      name: user.name
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Budget Categories endpoints
app.get('/api/categories/:userId', (req, res) => {
  try {
    const stmt = db.prepare('SELECT * FROM budget_categories WHERE user_id = ? ORDER BY created_at DESC');
    const categories = stmt.all(parseInt(req.params.userId));
    res.json(categories);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/categories', (req, res) => {
  const { user_id, name, percentage } = req.body;
  
  if (!user_id || !name || percentage === undefined) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  try {
    const stmt = db.prepare(`
      INSERT INTO budget_categories (user_id, name, percentage, created_at)
      VALUES (?, ?, ?, ?)
    `);
    
    const result = stmt.run(user_id, name, percentage, Date.now());
    
    res.json({
      id: result.lastInsertRowid,
      user_id,
      name,
      percentage,
      created_at: Date.now()
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/categories/:id', (req, res) => {
  try {
    const stmt = db.prepare('DELETE FROM budget_categories WHERE id = ?');
    stmt.run(parseInt(req.params.id));
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Income Sources endpoints
app.get('/api/income-sources/:userId', (req, res) => {
  try {
    const stmt = db.prepare('SELECT * FROM income_sources WHERE user_id = ? ORDER BY created_at DESC');
    const sources = stmt.all(parseInt(req.params.userId));
    res.json(sources);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/income-sources', (req, res) => {
  const { user_id, name } = req.body;
  
  if (!user_id || !name) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  try {
    const stmt = db.prepare(`
      INSERT INTO income_sources (user_id, name, created_at)
      VALUES (?, ?, ?)
    `);
    
    const result = stmt.run(user_id, name, Date.now());
    
    res.json({
      id: result.lastInsertRowid,
      user_id,
      name,
      created_at: Date.now()
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Income Logs endpoints
app.get('/api/income-logs/:userId', (req, res) => {
  try {
    const stmt = db.prepare('SELECT * FROM income_logs WHERE user_id = ? ORDER BY log_date DESC, created_at DESC');
    const logs = stmt.all(parseInt(req.params.userId));
    res.json(logs);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/income-logs', (req, res) => {
  const {
    user_id,
    source_id,
    amount,
    tax_amount,
    tax_type,
    superannuation_amount,
    superannuation_type,
    log_date
  } = req.body;

  if (!user_id || !source_id || !amount) {
    return res.status(400).json({ error: 'Missing required fields' });
  }

  try {
    // Calculate net income
    let netIncome = amount;
    if (tax_type === 'percentage') {
      netIncome -= (amount * tax_amount) / 100;
    } else {
      netIncome -= tax_amount;
    }

    // Calculate superannuation (from gross)
    let superAmount = superannuation_amount;
    if (superannuation_type === 'percentage') {
      superAmount = (amount * superannuation_amount) / 100;
    }

    // Insert income log
    const logStmt = db.prepare(`
      INSERT INTO income_logs (
        user_id, source_id, amount, tax_amount, tax_type,
        superannuation_amount, superannuation_type, log_date, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const logResult = logStmt.run(
      user_id,
      source_id,
      amount,
      tax_type === 'percentage' ? (amount * tax_amount) / 100 : tax_amount,
      tax_type,
      superAmount,
      superannuation_type,
      log_date,
      Date.now()
    );

    // Get categories and allocate
    const catStmt = db.prepare('SELECT * FROM budget_categories WHERE user_id = ?');
    const categories = catStmt.all(user_id);

    const allocStmt = db.prepare(`
      INSERT INTO category_allocations (income_log_id, category_id, amount, created_at)
      VALUES (?, ?, ?, ?)
    `);

    categories.forEach(cat => {
      const allocAmount = (netIncome * cat.percentage) / 100;
      allocStmt.run(logResult.lastInsertRowid, cat.id, allocAmount, Date.now());
    });

    res.json({
      id: logResult.lastInsertRowid,
      user_id,
      source_id,
      amount,
      tax_amount: tax_type === 'percentage' ? (amount * tax_amount) / 100 : tax_amount,
      tax_type,
      superannuation_amount: superAmount,
      superannuation_type,
      log_date,
      created_at: Date.now()
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Monthly Summary endpoint
app.get('/api/monthly-summary/:userId/:month/:year', (req, res) => {
  const { userId, month, year } = req.params;

  try {
    // Get all income logs for the month
    const logsStmt = db.prepare(`
      SELECT * FROM income_logs
      WHERE user_id = ? AND strftime('%m', log_date) = ? AND strftime('%Y', log_date) = ?
    `);
    const logs = logsStmt.all(userId, String(month).padStart(2, '0'), year);

    let totalIncome = 0;
    let totalTax = 0;
    let totalSuperannuation = 0;

    logs.forEach(log => {
      totalIncome += log.amount;
      totalTax += log.tax_amount;
      totalSuperannuation += log.superannuation_amount;
    });

    const netIncome = totalIncome - totalTax;

    // Get category breakdown
    const catStmt = db.prepare(`
      SELECT bc.id, bc.name, bc.percentage, SUM(ca.amount) as total
      FROM budget_categories bc
      LEFT JOIN category_allocations ca ON bc.id = ca.category_id
      LEFT JOIN income_logs il ON ca.income_log_id = il.id
      WHERE bc.user_id = ? AND (il.id IS NULL OR (strftime('%m', il.log_date) = ? AND strftime('%Y', il.log_date) = ?))
      GROUP BY bc.id, bc.name, bc.percentage
    `);
    const categoryBreakdown = catStmt.all(userId, String(month).padStart(2, '0'), year);

    res.json({
      month: parseInt(month),
      year: parseInt(year),
      totalIncome,
      totalTax,
      totalSuperannuation,
      netIncome,
      categoryBreakdown: categoryBreakdown.map(cat => ({
        id: cat.id,
        name: cat.name,
        percentage: cat.percentage,
        total: cat.total || 0
      }))
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Health check endpoint
app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// Serve the frontend
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
