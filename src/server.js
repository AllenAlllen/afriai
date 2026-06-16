require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');
const { Pool } = require('pg');
const crypto = require('crypto');

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

// ============ Supabase ============
const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_SERVICE_KEY // service key for server-side
);

// ============ PostgreSQL ============
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

// ============ Auth Middleware ============
async function requireAuth(req, res, next) {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'Not authenticated' });

    const { data: { user }, error } = await supabase.auth.getUser(token);
    if (error || !user) return res.status(401).json({ error: 'Invalid token' });

    req.user = user;
    next();
}

// ============ Auth Routes ============

// 获取当前用户
app.get('/api/auth/me', requireAuth, async (req, res) => {
    try {
        const { rows } = await pool.query(
            'SELECT * FROM profiles WHERE id = $1', [req.user.id]
        );
        if (rows.length === 0) {
            // Profile 可能还没被 trigger 创建，手动创建
            const { rows: newProfile } = await pool.query(
                `INSERT INTO profiles (id, email, full_name, avatar_url)
                 VALUES ($1, $2, $3, $4) RETURNING *`,
                [req.user.id, req.user.email,
                 req.user.user_metadata?.full_name || '',
                 req.user.user_metadata?.avatar_url || '']
            );
            return res.json(newProfile[0]);
        }
        res.json(rows[0]);
    } catch (err) {
        console.error('Error fetching profile:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ API Key Routes ============

// 生成/获取 API Key
app.post('/api/user/apikey', requireAuth, async (req, res) => {
    try {
        const { rows } = await pool.query(
            'SELECT oneapi_token FROM profiles WHERE id = $1',
            [req.user.id]
        );

        if (rows[0]?.oneapi_token) {
            return res.json({ apiKey: rows[0].oneapi_token, exists: true });
        }

        // 生成新 API Key: sk-afriai-xxxx
        const apiKey = 'sk-afriai-' + crypto.randomBytes(24).toString('hex');

        await pool.query(
            'UPDATE profiles SET oneapi_token = $1 WHERE id = $2',
            [apiKey, req.user.id]
        );

        res.json({ apiKey, exists: false });
    } catch (err) {
        console.error('Error generating API key:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// 重新生成 API Key
app.put('/api/user/apikey', requireAuth, async (req, res) => {
    try {
        const apiKey = 'sk-afriai-' + crypto.randomBytes(24).toString('hex');
        await pool.query(
            'UPDATE profiles SET oneapi_token = $1 WHERE id = $2',
            [apiKey, req.user.id]
        );
        res.json({ apiKey });
    } catch (err) {
        console.error('Error regenerating API key:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Deposit Routes ============

// 获取充值地址
app.get('/api/deposit/address', requireAuth, (req, res) => {
    res.json({
        TRC20: process.env.USDT_TRC20_ADDRESS || '设置后可用',
        ERC20: process.env.USDT_ERC20_ADDRESS || '设置后可用',
        BEP20: process.env.USDT_BEP20_ADDRESS || '设置后可用',
    });
});

// 提交充值请求
app.post('/api/deposit', requireAuth, async (req, res) => {
    const { amount_usd, network, tx_hash, from_address } = req.body;

    if (!amount_usd || amount_usd < 1) {
        return res.status(400).json({ error: 'Minimum deposit is $1' });
    }
    if (!network || !['TRC20', 'ERC20', 'BEP20'].includes(network)) {
        return res.status(400).json({ error: 'Invalid network' });
    }

    try {
        const { rows } = await pool.query(
            `INSERT INTO deposits (user_id, amount_cents, currency, network, tx_hash, from_address)
             VALUES ($1, $2, 'USDT', $3, $4, $5) RETURNING *`,
            [req.user.id, Math.round(amount_usd * 100), network, tx_hash || null, from_address || null]
        );
        res.json(rows[0]);
    } catch (err) {
        console.error('Error creating deposit:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// 我的充值记录
app.get('/api/deposits', requireAuth, async (req, res) => {
    try {
        const { rows } = await pool.query(
            `SELECT id, amount_cents, currency, network, tx_hash, status, created_at, confirmed_at
             FROM deposits WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50`,
            [req.user.id]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Dashboard / Usage ============

app.get('/api/dashboard', requireAuth, async (req, res) => {
    try {
        const { rows } = await pool.query(
            'SELECT * FROM user_dashboard WHERE id = $1',
            [req.user.id]
        );
        if (rows.length === 0) return res.status(404).json({ error: 'Profile not found' });
        res.json(rows[0]);
    } catch (err) {
        console.error('Error fetching dashboard:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/usage', requireAuth, async (req, res) => {
    const { days = 30 } = req.query;
    try {
        const { rows } = await pool.query(
            `SELECT
                date_trunc('day', created_at)::date AS date,
                model,
                COUNT(*) AS requests,
                SUM(total_tokens) AS tokens,
                SUM(cost_cents) AS cost_cents
             FROM usage_logs
             WHERE user_id = $1 AND created_at >= NOW() - INTERVAL '${parseInt(days)} days'
             GROUP BY date, model
             ORDER BY date DESC`,
            [req.user.id]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Admin: Confirm Deposit ============
app.post('/api/admin/deposit/:id/confirm', requireAuth, async (req, res) => {
    // 检查是否管理员
    const { rows: adminCheck } = await pool.query(
        'SELECT is_admin FROM profiles WHERE id = $1', [req.user.id]
    );
    if (!adminCheck[0]?.is_admin) {
        return res.status(403).json({ error: 'Admin only' });
    }

    const { id } = req.params;
    try {
        await pool.query('BEGIN');

        const { rows: deposit } = await pool.query(
            `UPDATE deposits SET status = 'confirmed', confirmed_at = NOW()
             WHERE id = $1 AND status = 'pending' RETURNING *`,
            [id]
        );

        if (deposit.length === 0) {
            await pool.query('ROLLBACK');
            return res.status(404).json({ error: 'Deposit not found or already processed' });
        }

        // 加余额
        await pool.query(
            `UPDATE profiles SET
                balance_cents = balance_cents + $1,
                total_spent_cents = total_spent_cents + $1
             WHERE id = $2`,
            [deposit[0].amount_cents, deposit[0].user_id]
        );

        await pool.query('COMMIT');
        res.json({ success: true, deposit: deposit[0] });
    } catch (err) {
        await pool.query('ROLLBACK');
        console.error('Error confirming deposit:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Fallback ============
app.use((req, res) => {
    if (req.path.startsWith('/api/')) {
        return res.status(404).json({ error: 'Not found' });
    }
    res.sendFile(path.join(__dirname, '../public/index.html'));
});

// ============ Start ============
const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
    console.log(`🚀 AfriAI server running on port ${PORT}`);
});
