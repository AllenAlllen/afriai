-- ============================================
-- AfriAI Database Schema (v2 - Wallet Support)
-- PostgreSQL / Supabase
-- ============================================

-- 用户表 (Supabase Auth 管理邮箱登录，这里存扩展信息)
CREATE TABLE IF NOT EXISTS public.profiles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- Supabase Auth 关联 (邮箱登录用户)
    auth_id         UUID UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
    email           TEXT UNIQUE,
    full_name       TEXT,
    avatar_url      TEXT,
    -- 钱包登录用户
    wallet_address  TEXT UNIQUE,
    wallet_chain    TEXT,              -- solana / ethereum / bnb / tron
    -- 登录方式
    login_method    TEXT NOT NULL DEFAULT 'email'
                    CHECK (login_method IN ('email', 'google', 'wallet')),
    -- OneAPI 关联
    oneapi_user_id  INTEGER,
    oneapi_token    TEXT,              -- 用户的 API Key
    -- 余额 (单位: 美分，避免浮点精度问题)
    balance_cents   INTEGER NOT NULL DEFAULT 0,
    -- 统计
    total_spent_cents BIGINT NOT NULL DEFAULT 0,
    total_tokens    BIGINT NOT NULL DEFAULT 0,
    -- 状态
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    is_admin        BOOLEAN NOT NULL DEFAULT FALSE,
    -- Nonce for wallet signature verification
    wallet_nonce    TEXT,
    -- 时间
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 自动更新 updated_at
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS profiles_updated_at ON public.profiles;
CREATE TRIGGER profiles_updated_at
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at();

-- 邮箱/Google 新用户注册时自动创建 profile
CREATE OR REPLACE FUNCTION handle_new_user()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO public.profiles (auth_id, email, full_name, avatar_url, login_method)
    VALUES (
        NEW.id,
        NEW.email,
        COALESCE(NEW.raw_user_meta_data->>'full_name', NEW.raw_user_meta_data->>'name', ''),
        COALESCE(NEW.raw_user_meta_data->>'avatar_url', ''),
        CASE
            WHEN NEW.raw_user_meta_data->>'iss' = 'https://accounts.google.com' THEN 'google'
            ELSE 'email'
        END
    )
    ON CONFLICT (email) DO NOTHING;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW
    EXECUTE FUNCTION handle_new_user();

-- 充值记录表
CREATE TABLE IF NOT EXISTS public.deposits (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    -- 充值信息
    amount_cents    INTEGER NOT NULL,
    currency        TEXT NOT NULL DEFAULT 'USDT',
    network         TEXT NOT NULL,              -- TRC20 / ERC20 / BEP20 / SOL
    tx_hash         TEXT,
    from_address    TEXT,
    -- 状态
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'confirmed', 'rejected', 'expired')),
    confirmed_at    TIMESTAMPTZ,
    -- 时间
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '24 hours'
);

CREATE INDEX IF NOT EXISTS idx_deposits_user_id ON public.deposits(user_id);
CREATE INDEX IF NOT EXISTS idx_deposits_status ON public.deposits(status);
CREATE INDEX IF NOT EXISTS idx_deposits_tx_hash ON public.deposits(tx_hash);

-- API 使用记录表
CREATE TABLE IF NOT EXISTS public.usage_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    model           TEXT NOT NULL,
    endpoint        TEXT NOT NULL DEFAULT '/v1/chat/completions',
    prompt_tokens   INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens    INTEGER NOT NULL DEFAULT 0,
    cost_cents      INTEGER NOT NULL DEFAULT 0,
    request_id      TEXT,
    latency_ms      INTEGER,
    status_code     INTEGER,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_usage_user_id ON public.usage_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_usage_created_at ON public.usage_logs(created_at);

-- JWT secrets for wallet auth (store a signing key)
CREATE TABLE IF NOT EXISTS public.jwt_config (
    id      INTEGER PRIMARY KEY DEFAULT 1,
    secret  TEXT NOT NULL DEFAULT encode(gen_random_bytes(32), 'hex')
);

-- Initialize JWT secret if not exists
INSERT INTO public.jwt_config (id) VALUES (1) ON CONFLICT DO NOTHING;

-- 视图: 用户仪表盘数据
CREATE OR REPLACE VIEW public.user_dashboard AS
SELECT
    p.id,
    COALESCE(p.email, p.wallet_address) AS identifier,
    p.email,
    p.full_name,
    p.avatar_url,
    p.wallet_address,
    p.wallet_chain,
    p.login_method,
    p.balance_cents,
    p.total_spent_cents,
    p.total_tokens,
    p.oneapi_token IS NOT NULL AS has_api_key,
    p.oneapi_token,
    p.created_at,
    COALESCE(u.monthly_tokens, 0) AS monthly_tokens,
    COALESCE(u.monthly_cost_cents, 0) AS monthly_cost_cents,
    COALESCE(u.monthly_requests, 0) AS monthly_requests
FROM public.profiles p
LEFT JOIN (
    SELECT
        user_id,
        SUM(total_tokens) AS monthly_tokens,
        SUM(cost_cents) AS monthly_cost_cents,
        COUNT(*) AS monthly_requests
    FROM public.usage_logs
    WHERE created_at >= date_trunc('month', NOW())
    GROUP BY user_id
) u ON u.user_id = p.id;
