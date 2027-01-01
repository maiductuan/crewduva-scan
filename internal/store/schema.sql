-- SPDX-License-Identifier: AGPL-3.0-only

CREATE TABLE IF NOT EXISTS orgs (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS users (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL REFERENCES orgs,
  email text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash bytea PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS targets (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL REFERENCES orgs,
  kind text NOT NULL CHECK (kind IN ('source','image','domain','url')),
  name text NOT NULL,
  value text NOT NULL,
  verify_token text NOT NULL,
  verified_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, kind, name),
  UNIQUE (org_id, id)
);
-- Khóa ngoại kèm org_id: bản ghi của khách này không thể trỏ sang mục tiêu của khách khác.
CREATE TABLE IF NOT EXISTS tasks (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL,
  target_id bigint NOT NULL,
  plugin text NOT NULL,
  origin text NOT NULL DEFAULT 'scan' CHECK (origin IN ('scan','import')),
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed')),
  error text,
  found int,
  created_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz,
  FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS tasks_queue ON tasks (id) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS tasks_org ON tasks (org_id, id DESC);
CREATE TABLE IF NOT EXISTS findings (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL,
  target_id bigint NOT NULL,
  plugin text NOT NULL,
  fingerprint text NOT NULL,
  rule text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  title text NOT NULL,
  location text NOT NULL,
  line int NOT NULL DEFAULT 0,
  url text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','ignored','fixed')),
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, target_id, plugin, fingerprint),
  FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS findings_list ON findings (org_id, status, severity, id DESC);

-- Nâng cấp cho database tạo từ bản trước.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS snippet text NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS snippet_start int NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS progress int;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS heartbeat_at timestamptz;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cancel_requested boolean NOT NULL DEFAULT false;
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_status_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_status_check CHECK (status IN ('queued','running','done','failed','canceled'));
-- Kho git, vai trò, khóa API, lịch quét.
ALTER TABLE targets DROP CONSTRAINT IF EXISTS targets_kind_check;
ALTER TABLE targets ADD CONSTRAINT targets_kind_check CHECK (kind IN ('source','git','image','domain','url'));
ALTER TABLE targets ADD COLUMN IF NOT EXISTS ref text NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN IF NOT EXISTS provider text NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN IF NOT EXISTS secret bytea;
ALTER TABLE users ADD COLUMN IF NOT EXISTS role text NOT NULL DEFAULT 'admin' CHECK (role IN ('admin','member','viewer'));
CREATE TABLE IF NOT EXISTS api_tokens (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL REFERENCES orgs,
  name text NOT NULL,
  token_hash bytea NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS attempts int NOT NULL DEFAULT 0;
-- Đuôi file có trong mã nguồn; NULL là chưa quét nên chưa biết.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS exts text[];
-- Cấu hình quét nằm trên tài sản: công cụ, lịch, bật/tắt tự động, khóa trigger.
ALTER TABLE targets ADD COLUMN IF NOT EXISTS plugins text[] NOT NULL DEFAULT '{}';
ALTER TABLE targets ADD COLUMN IF NOT EXISTS every_hours int NOT NULL DEFAULT 0 CHECK (every_hours BETWEEN 0 AND 720);
ALTER TABLE targets ADD COLUMN IF NOT EXISTS next_run timestamptz;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS enabled boolean NOT NULL DEFAULT true;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS hook_hash bytea;
-- Lịch theo từng công cụ của bản trước chuyển vào tài sản rồi bỏ bảng.
DO $$ BEGIN
  IF to_regclass('schedules') IS NOT NULL THEN
    UPDATE targets g SET plugins=s.plugins, every_hours=s.every_hours, next_run=s.next_run
      FROM (SELECT target_id, array_agg(plugin ORDER BY plugin) AS plugins, min(every_hours) AS every_hours, min(next_run) AS next_run
        FROM schedules GROUP BY target_id) s WHERE g.id=s.target_id;
    DROP TABLE schedules;
  END IF;
END $$;

-- Quy tắc ẩn: phát hiện khớp vẫn được lưu, chỉ không tính là đang mở.
CREATE TABLE IF NOT EXISTS ignores (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL REFERENCES orgs,
  target_id bigint, -- NULL: mọi tài sản của tổ chức
  plugin text NOT NULL DEFAULT '', -- trống: mọi công cụ
  rule text NOT NULL DEFAULT '',
  path text NOT NULL DEFAULT '', -- mẫu người dùng gõ, và biểu thức tương ứng
  path_regex text NOT NULL DEFAULT '',
  reason text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (rule <> '' OR path <> ''),
  FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id) ON DELETE CASCADE
);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ignore_id bigint REFERENCES ignores ON DELETE SET NULL;

ALTER TABLE targets ADD COLUMN IF NOT EXISTS hook_secret bytea;

-- Pull request: tác vụ mang số PR và commit; kết quả nằm riêng, không đụng danh sách của nhánh chính.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS pr int NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS sha text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS pulls (
  org_id bigint NOT NULL,
  target_id bigint NOT NULL,
  pr int NOT NULL,
  sha text NOT NULL,
  title text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (target_id, pr),
  FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS pr_findings (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id bigint NOT NULL,
  target_id bigint NOT NULL,
  pr int NOT NULL,
  plugin text NOT NULL,
  fingerprint text NOT NULL,
  rule text NOT NULL,
  severity text NOT NULL,
  title text NOT NULL,
  location text NOT NULL,
  line int NOT NULL,
  url text NOT NULL,
  snippet text NOT NULL,
  snippet_start int NOT NULL,
  UNIQUE (target_id, pr, plugin, fingerprint),
  FOREIGN KEY (org_id, target_id) REFERENCES targets (org_id, id) ON DELETE CASCADE
);

ALTER TABLE pulls ADD COLUMN IF NOT EXISTS base text NOT NULL DEFAULT ''; -- nhánh đích của pull request

-- Bỏ mốc so sánh của pull request: kết quả PR là mọi lỗi tại commit của nó.
DROP TABLE IF EXISTS base_findings;
DELETE FROM tasks WHERE pr < 0;
