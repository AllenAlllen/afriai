-- ============================================
-- AfriAI Database Schema
-- PostgreSQL / Supabase
-- ============================================

-- 用户表 (Supabase Auth 自动管理 auth.users，这里存扩展信息)
CREATE TABLE IF NOT EXISTS public.profiles (
    id              UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    email           TEXT UNIQUE NOT NULL,
    full_name       TEXT,
    avatar_url      TEXT,
    -- OneAPI 关联
    oneapi_user_id  INTEGER,
    oneapi_token    TEXT,          -- 用户的 API Key
    -- 余额 (单位: 美分，避免浮点精度问题)
    balance_cents   INTEGER NOT NULL DEFAULT 0,
    -- 统计
    total_spent_cents BIGINT NOT NULL DEFAULT 0,
    total_tokens    BIGINT NOT NULL DEFAULT 0,
    -- 状态
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    is_admin        BOOLEAN NOT NULL DEFAULT FALSE,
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

CREATE TRIGGER profiles_updated_at
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at();

-- 新用户注册时自动创建 profile
CREATE OR REPLACE FUNCTION handle_new_user()
RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO public.profiles (id, email, full_name, avatar_url)
    VALUES (
        NEW.id,
        NEW.email,
        COALESCE(NEW.raw_user_meta_data->>'full_name', NEW.raw_user_meta_data->>'name', ''),
        COALESCE(NEW.raw_user_meta_data->>'avatar_url', '')
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW
    EXECUTE FUNCTION handle_new_user();

-- 充值记录表
CREATE TABLE IF NOT EXISTS public.deposits (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    -- 充值信息
    amount_cents    INTEGER NOT NULL,          -- 充值金额 (美分)
    currency        TEXT NOT NULL DEFAULT 'USDT',
    network         TEXT NOT NULL,              -- TRC20 / ERC20 / BEP20
    tx_hash         TEXT,                       -- 链上交易哈希
    from_address    TEXT,                       -- 发送地址
    -- 状态
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'confirmed', 'rejected', 'expired')),
    confirmed_at    TIMESTAMPTZ,
    -- 时间
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '24 hours'
);

CREATE INDEX idx_deposits_user_id ON public.deposits(user_id);
CREATE INDEX idx_deposits_status ON public.deposits(status);
CREATE INDEX idx_deposits_tx_hash ON public.deposits(tx_hash);

-- API 使用记录表
CREATE TABLE IF NOT EXISTS public.usage_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
    -- 调用信息
    model           TEXT NOT NULL,
    endpoint        TEXT NOT NULL DEFAULT '/v1/chat/completions',
    -- Token 统计
    prompt_tokens   INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens    INTEGER NOT NULL DEFAULT 0,
    -- 费用 (美分)
    cost_cents      INTEGER NOT NULL DEFAULT 0,
    -- 请求信息
    request_id      TEXT,
    latency_ms      INTEGER,
    status_code     INTEGER,
    -- 时间
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_usage_user_id ON public.usage_logs(user_id);
CREATE INDEX idx_usage_created_at ON public.usage_logs(created_at);
CREATE INDEX idx_usage_model ON public.usage_logs(model);

-- RLS (Row Level Security) - Supabase 安全策略
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.deposits ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_logs ENABLE ROW LEVEL SECURITY;

-- 用户只能看自己的数据
CREATE POLICY "Users can view own profile"
    ON public.profiles FOR SELECT
    USING (auth.uid() = id);

CREATE POLICY "Users can update own profile"
    ON public.profiles FOR UPDATE
    USING (auth.uid() = id)
    WITH CHECK (auth.uid() = id);

CREATE POLICY "Users can view own deposits"
    ON public.deposits FOR SELECT
    USING (auth.uid() = user_id);

CREATE POLICY "Users can create own deposits"
    ON public.deposits FOR INSERT
    WITH CHECK (auth.uid() = user_id);

CREATE POLICY "Users can view own usage"
    ON public.usage_logs FOR SELECT
    USING (auth.uid() = user_id);

-- 管理员可以看所有数据
CREATE POLICY "Admins can view all profiles"
    ON public.profiles FOR SELECT
    USING (
        EXISTS (
            SELECT 1 FROM public.profiles
            WHERE id = auth.uid() AND is_admin = TRUE
        )
    );

-- 视图: 用户仪表盘数据
CREATE OR REPLACE VIEW public.user_dashboard AS
SELECT
    p.id,
    p.email,
    p.full_name,
    p.avatar_url,
    p.balance_cents,
    p.total_spent_cents,
    p.total_tokens,
    p.oneapi_token IS NOT NULL AS has_api_key,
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
