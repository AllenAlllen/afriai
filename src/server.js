require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const path = require('path');
const { createClient } = require('@supabase/supabase-js');
const { Pool } = require('pg');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../public')));

// ============ Supabase ============
const supabase = createClient(
    process.env.SUPABASE_URL,
    process.env.SUPABASE_SERVICE_KEY
);

// ============ PostgreSQL ============
const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

// ============ JWT Secret ============
const JWT_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

// ============ Auth Middleware (supports both Supabase + Wallet JWT) ============
async function requireAuth(req, res, next) {
    const token = req.headers.authorization?.replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'Not authenticated' });

    // Try wallet JWT first
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        if (decoded.type === 'wallet') {
            const { rows } = await pool.query(
                'SELECT * FROM profiles WHERE id = $1', [decoded.userId]
            );
            if (rows.length > 0) {
                req.user = rows[0];
                req.authMethod = 'wallet';
                return next();
            }
        }
    } catch (e) { /* not a wallet JWT */ }

    // Try Supabase token
    const { data: { user }, error } = await supabase.auth.getUser(token);
    if (!error && user) {
        req.user = user;
        req.authMethod = 'supabase';
        return next();
    }

    return res.status(401).json({ error: 'Invalid token' });
}

// ============ Auth Routes ============

// 获取当前用户
app.get('/api/auth/me', requireAuth, async (req, res) => {
    try {
        let profile;
        if (req.authMethod === 'wallet') {
            profile = req.user; // already fetched in middleware
        } else {
            const { rows } = await pool.query(
                'SELECT * FROM profiles WHERE auth_id = $1 OR email = $1',
                [req.user.id]
            );
            if (rows.length === 0) {
                const { rows: newProfile } = await pool.query(
                    `INSERT INTO profiles (auth_id, email, full_name, avatar_url, login_method)
                     VALUES ($1, $2, $3, $4, 'email') RETURNING *`,
                    [req.user.id, req.user.email,
                     req.user.user_metadata?.full_name || '',
                     req.user.user_metadata?.avatar_url || '']
                );
                profile = newProfile[0];
            } else {
                profile = rows[0];
            }
        }
        res.json(profile);
    } catch (err) {
        console.error('Error fetching profile:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Wallet Auth Routes ============

// 获取签名 nonce
app.post('/api/wallet/nonce', async (req, res) => {
    const { address, chain } = req.body;
    if (!address || !chain) {
        return res.status(400).json({ error: 'Address and chain required' });
    }

    const nonce = crypto.randomBytes(16).toString('hex');
    const message = `Sign this message to verify your wallet on AfriAI.\n\nNonce: ${nonce}\nTimestamp: ${Date.now()}`;

    try {
        // Store nonce
        const { rows } = await pool.query(
            `INSERT INTO profiles (wallet_address, wallet_chain, wallet_nonce, login_method)
             VALUES ($1, $2, $3, 'wallet')
             ON CONFLICT (wallet_address)
             DO UPDATE SET wallet_nonce = $3, wallet_chain = $2
             RETURNING id`,
            [address.toLowerCase(), chain, nonce]
        );

        res.json({ message, nonce, userId: rows[0].id });
    } catch (err) {
        console.error('Nonce error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// 验证签名并登录
app.post('/api/wallet/verify', async (req, res) => {
    const { address, chain, message, signature } = req.body;
    if (!address || !chain || !message || !signature) {
        return res.status(400).json({ error: 'Missing required fields' });
    }

    try {
        // Find user by wallet address
        const { rows } = await pool.query(
            'SELECT * FROM profiles WHERE wallet_address = $1',
            [address.toLowerCase()]
        );

        if (rows.length === 0) {
            return res.status(400).json({ error: 'Wallet not registered. Request nonce first.' });
        }

        const user = rows[0];

        // Verify the nonce matches
        if (!message.includes(user.wallet_nonce)) {
            return res.status(400).json({ error: 'Invalid or expired nonce' });
        }

        // Verify signature based on chain
        let isValid = false;

        if (chain === 'solana') {
            isValid = await verifySolanaSignature(address, message, signature);
        } else if (['ethereum', 'bnb'].includes(chain)) {
            isValid = await verifyEvmSignature(address, message, signature);
        } else if (chain === 'tron') {
            isValid = await verifyTronSignature(address, message, signature);
        }

        if (!isValid) {
            return res.status(400).json({ error: 'Invalid signature' });
        }

        // Clear nonce (one-time use)
        await pool.query(
            'UPDATE profiles SET wallet_nonce = NULL WHERE id = $1',
            [user.id]
        );

        // Generate JWT
        const token = jwt.sign(
            { userId: user.id, wallet: address, chain, type: 'wallet' },
            JWT_SECRET,
            { expiresIn: '7d' }
        );

        res.json({
            token,
            user: {
                id: user.id,
                wallet_address: user.wallet_address,
                wallet_chain: user.wallet_chain,
                balance_cents: user.balance_cents,
                login_method: 'wallet'
            }
        });
    } catch (err) {
        console.error('Verify error:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Signature Verification ============

// EVM (Ethereum / BNB) - uses ecrecover
async function verifyEvmSignature(address, message, signature) {
    try {
        const ethers = require('ethers');
        const recovered = ethers.utils.verifyMessage(message, signature);
        return recovered.toLowerCase() === address.toLowerCase();
    } catch (err) {
        console.error('EVM verify error:', err);
        // Fallback: manual ecrecover
        try {
            const { hashMessage, recoverPublicKey } = require('ethers');
            const msgHash = hashMessage(message);
            const pubKey = recoverPublicKey(msgHash, signature);
            const recoveredAddr = ethers.utils.computeAddress(pubKey);
            return recoveredAddr.toLowerCase() === address.toLowerCase();
        } catch (e) {
            console.error('EVM verify fallback error:', e);
            return false;
        }
    }
}

// Solana - ed25519 signature verification
async function verifySolanaSignature(address, message, signature) {
    try {
        const nacl = require('tweetnacl');
        const bs58 = require('bs58');

        const publicKey = bs58.decode(address);
        const msgBytes = new TextEncoder().encode(message);
        const sigBytes = Buffer.from(signature, 'base64');

        return nacl.sign.detached.verify(msgBytes, sigBytes, publicKey);
    } catch (err) {
        console.error('Solana verify error:', err);
        return false;
    }
}

// Tron - TRX signature verification
async function verifyTronSignature(address, message, signature) {
    try {
        const ethers = require('ethers');
        // Tron uses the same ecrecover as EVM but with a Tron address format
        const recovered = ethers.utils.verifyMessage(message, signature);
        // Convert ETH address to Tron address format (T...)
        const tronAddr = 'T' + recovered.slice(2).toUpperCase();
        // Tron addresses are case-insensitive for comparison
        return tronAddr.toLowerCase() === address.toLowerCase() ||
               recovered.toLowerCase() === address.toLowerCase();
    } catch (err) {
        console.error('Tron verify error:', err);
        return false;
    }
}

// ============ API Key Routes ============

app.post('/api/user/apikey', requireAuth, async (req, res) => {
    try {
        const userId = req.authMethod === 'wallet' ? req.user.id : req.user.id;
        const { rows } = await pool.query(
            'SELECT oneapi_token FROM profiles WHERE id = $1', [userId]
        );

        if (rows[0]?.oneapi_token) {
            return res.json({ apiKey: rows[0].oneapi_token, exists: true });
        }

        const apiKey = 'sk-afriai-' + crypto.randomBytes(24).toString('hex');
        await pool.query(
            'UPDATE profiles SET oneapi_token = $1 WHERE id = $2',
            [apiKey, userId]
        );
        res.json({ apiKey, exists: false });
    } catch (err) {
        console.error('Error generating API key:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.put('/api/user/apikey', requireAuth, async (req, res) => {
    try {
        const userId = req.authMethod === 'wallet' ? req.user.id : req.user.id;
        const apiKey = 'sk-afriai-' + crypto.randomBytes(24).toString('hex');
        await pool.query(
            'UPDATE profiles SET oneapi_token = $1 WHERE id = $2',
            [apiKey, userId]
        );
        res.json({ apiKey });
    } catch (err) {
        console.error('Error regenerating API key:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Deposit Routes ============

app.get('/api/deposit/address', requireAuth, (req, res) => {
    res.json({
        TRC20: process.env.USDT_TRC20_ADDRESS || 'Not configured',
        ERC20: process.env.USDT_ERC20_ADDRESS || 'Not configured',
        BEP20: process.env.USDT_BEP20_ADDRESS || 'Not configured',
        SOL: process.env.USDT_SOL_ADDRESS || 'Not configured',
    });
});

app.post('/api/deposit', requireAuth, async (req, res) => {
    const { amount_usd, network, tx_hash, from_address } = req.body;
    const userId = req.authMethod === 'wallet' ? req.user.id : req.user.id;

    if (!amount_usd || amount_usd < 1) {
        return res.status(400).json({ error: 'Minimum deposit is $1' });
    }
    if (!network || !['TRC20', 'ERC20', 'BEP20', 'SOL'].includes(network)) {
        return res.status(400).json({ error: 'Invalid network' });
    }

    try {
        const { rows } = await pool.query(
            `INSERT INTO deposits (user_id, amount_cents, currency, network, tx_hash, from_address)
             VALUES ($1, $2, 'USDT', $3, $4, $5) RETURNING *`,
            [userId, Math.round(amount_usd * 100), network, tx_hash || null, from_address || null]
        );
        res.json(rows[0]);
    } catch (err) {
        console.error('Error creating deposit:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/deposits', requireAuth, async (req, res) => {
    const userId = req.authMethod === 'wallet' ? req.user.id : req.user.id;
    try {
        const { rows } = await pool.query(
            `SELECT id, amount_cents, currency, network, tx_hash, status, created_at, confirmed_at
             FROM deposits WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50`,
            [userId]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Dashboard ============

app.get('/api/dashboard', requireAuth, async (req, res) => {
    const userId = req.authMethod === 'wallet' ? req.user.id : req.user.id;
    try {
        const { rows } = await pool.query(
            'SELECT * FROM user_dashboard WHERE id = $1', [userId]
        );
        if (rows.length === 0) return res.status(404).json({ error: 'Profile not found' });
        res.json(rows[0]);
    } catch (err) {
        console.error('Error fetching dashboard:', err);
        res.status(500).json({ error: 'Server error' });
    }
});

app.get('/api/usage', requireAuth, async (req, res) => {
    const userId = req.authMethod === 'wallet' ? req.user.id : req.user.id;
    const { days = 30 } = req.query;
    try {
        const { rows } = await pool.query(
            `SELECT date_trunc('day', created_at)::date AS date, model,
                    COUNT(*) AS requests, SUM(total_tokens) AS tokens,
                    SUM(cost_cents) AS cost_cents
             FROM usage_logs
             WHERE user_id = $1 AND created_at >= NOW() - INTERVAL '${parseInt(days)} days'
             GROUP BY date, model ORDER BY date DESC`,
            [userId]
        );
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: 'Server error' });
    }
});

// ============ Admin ============

app.post('/api/admin/deposit/:id/confirm', requireAuth, async (req, res) => {
    const adminId = req.authMethod === 'wallet' ? req.user.id : req.user.id;
    const { rows: adminCheck } = await pool.query(
        'SELECT is_admin FROM profiles WHERE id = $1', [adminId]
    );
    if (!adminCheck[0]?.is_admin) {
        return res.status(403).json({ error: 'Admin only' });
    }

    const { id } = req.params;
    try {
        await pool.query('BEGIN');
        const { rows: deposit } = await pool.query(
            `UPDATE deposits SET status = 'confirmed', confirmed_at = NOW()
             WHERE id = $1 AND status = 'pending' RETURNING *`, [id]
        );
        if (deposit.length === 0) {
            await pool.query('ROLLBACK');
            return res.status(404).json({ error: 'Not found or already processed' });
        }
        await pool.query(
            `UPDATE profiles SET balance_cents = balance_cents + $1
             WHERE id = $2`, [deposit[0].amount_cents, deposit[0].user_id]
        );
        await pool.query('COMMIT');
        res.json({ success: true, deposit: deposit[0] });
    } catch (err) {
        await pool.query('ROLLBACK');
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
