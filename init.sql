-- Эпизод 72, пример. SQL на живом PostgreSQL не запускался: проверьте на тестовой базе.
-- Выполняется только при первом запуске пустой базы.

CREATE TABLE leads (
  chat_id bigint PRIMARY KEY,                 -- номер личного чата тимлида с ботом
  name    text NOT NULL,
  active  boolean NOT NULL DEFAULT true
);
-- INSERT INTO leads (chat_id, name) VALUES (111111111, 'Тимлид');

CREATE TABLE repos (
  repo      text PRIMARY KEY,                 -- «владелец/репозиторий», как в GitHub
  auto_pass boolean NOT NULL DEFAULT true,    -- false: даже чистый pull request ждет кнопку тимлида
  active    boolean NOT NULL DEFAULT true
);
-- INSERT INTO repos (repo) VALUES ('my-org/shop-backend');

CREATE TABLE audits (
  id         bigserial PRIMARY KEY,
  repo       text NOT NULL REFERENCES repos,
  pr         int NOT NULL,
  sha        text NOT NULL CHECK (sha ~ '^[0-9a-f]{40}$'),
  title      text NOT NULL DEFAULT '',
  author     text NOT NULL DEFAULT '',
  status     text NOT NULL DEFAULT 'running'
             CHECK (status IN ('running', 'passed', 'waiting', 'allowed', 'rejected')),
  summary    text NOT NULL DEFAULT '',
  findings   jsonb NOT NULL DEFAULT '[]',     -- значения секретов сюда приходят только замаскированными
  gaps       jsonb NOT NULL DEFAULT '[]',
  skipped    jsonb NOT NULL DEFAULT '[]',
  decided_by text NOT NULL DEFAULT '',
  started_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (repo, pr, sha)
);

CREATE TABLE actions (
  id       bigserial PRIMARY KEY,
  audit_id bigint NOT NULL REFERENCES audits ON DELETE CASCADE,
  chat_id  bigint NOT NULL,                   -- 0: действие системы
  action   text NOT NULL,
  at       timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION say(p_chat bigint, p_text text) RETURNS jsonb LANGUAGE sql AS $$
  SELECT jsonb_build_object('event', 'none', 'replies', jsonb_build_array(jsonb_build_object('chat_id', p_chat, 'text', p_text)));
$$;

CREATE FUNCTION audit_state(p_audit bigint, p_event text, p_status text, p_description text) RETURNS jsonb LANGUAGE sql AS $$
  SELECT jsonb_build_object(
    'event', p_event, 'audit_id', a.id, 'repo', a.repo, 'pr', a.pr, 'sha', a.sha, 'title', a.title, 'author', a.author,
    'summary', a.summary, 'findings', a.findings, 'gaps', a.gaps, 'skipped', a.skipped, 'decided_by', a.decided_by,
    'staff', COALESCE((SELECT jsonb_agg(l.chat_id ORDER BY l.chat_id) FROM leads l WHERE l.active), '[]'::jsonb),
    'set_status', jsonb_build_object('state', p_status, 'description', p_description))
  FROM audits a WHERE a.id = p_audit;
$$;

-- Проверенный вебхук. Чужие репозитории и повторная доставка уже решенного коммита не запускают разбор.
CREATE FUNCTION start_audit(p_job jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  a audits%ROWTYPE;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM repos WHERE repo = p_job->>'repo' AND active) THEN
    RETURN jsonb_build_object('event', 'none');
  END IF;
  SELECT * INTO a FROM audits WHERE repo = p_job->>'repo' AND pr = (p_job->>'pr')::int AND sha = p_job->>'sha' FOR UPDATE;
  IF a.id IS NULL THEN
    INSERT INTO audits (repo, pr, sha, title, author)
    VALUES (p_job->>'repo', (p_job->>'pr')::int, p_job->>'sha', COALESCE(p_job->>'title', ''), COALESCE(p_job->>'author', ''))
    ON CONFLICT DO NOTHING RETURNING * INTO a;
    IF a.id IS NULL THEN RETURN jsonb_build_object('event', 'none'); END IF;
  ELSIF a.status = 'waiting' OR (a.status = 'running' AND a.started_at < now() - interval '2 hours') THEN
    -- повторная доставка вебхука: перепроверить (например, модель была недоступна)
    UPDATE audits SET status = 'running', started_at = now() WHERE id = a.id;
  ELSE
    RETURN jsonb_build_object('event', 'none');
  END IF;
  RETURN audit_state(a.id, 'started', 'pending', 'Идет проверка')
    || jsonb_build_object('next', 'audit', 'job', p_job);
END $$;

-- Результат разбора. Все, что не является явным «success», оставляет слияние закрытым.
CREATE FUNCTION save_audit(p_audit bigint, p_result jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  a audits%ROWTYPE;
  v text := COALESCE(p_result->>'verdict', 'pending');
  auto boolean;
BEGIN
  SELECT * INTO a FROM audits WHERE id = p_audit FOR UPDATE;
  IF a.id IS NULL OR a.status <> 'running' THEN
    RETURN jsonb_build_object('event', 'none');
  END IF;
  SELECT auto_pass INTO auto FROM repos WHERE repo = a.repo;
  IF v = 'success' AND NOT COALESCE(auto, false) THEN v := 'pending'; END IF;
  UPDATE audits SET
    status   = CASE WHEN v = 'success' THEN 'passed' ELSE 'waiting' END,
    summary  = COALESCE(p_result->>'summary', 'Разбор не удался: сервис не ответил'),
    findings = COALESCE(p_result->'findings', '[]'::jsonb),
    gaps     = COALESCE(p_result->'gaps', '["сервис проверки не ответил"]'::jsonb),
    skipped  = COALESCE(p_result->'skipped', '[]'::jsonb)
   WHERE id = p_audit RETURNING * INTO a;
  INSERT INTO actions (audit_id, chat_id, action) VALUES (p_audit, 0, 'verdict_' || v);
  IF v = 'success' THEN
    RETURN audit_state(p_audit, 'passed', 'success', a.summary);
  END IF;
  RETURN audit_state(p_audit, 'review', CASE WHEN v = 'failure' THEN 'failure' ELSE 'pending' END, a.summary);
END $$;

-- Кнопки тимлида. Строка проверки блокируется, поэтому двойное нажатие не сработает дважды.
CREATE FUNCTION decide(p_chat bigint, p_action text, p_audit bigint) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  a audits%ROWTYPE;
  who text;
BEGIN
  SELECT name INTO who FROM leads WHERE chat_id = p_chat AND active;
  IF who IS NULL OR p_action NOT IN ('allow', 'block') THEN
    RETURN jsonb_build_object('event', 'none');
  END IF;
  SELECT * INTO a FROM audits WHERE id = p_audit FOR UPDATE;
  IF a.id IS NULL THEN
    RETURN jsonb_build_object('event', 'none');
  END IF;
  IF a.status <> 'waiting' THEN
    RETURN say(p_chat, 'По этой проверке решение уже принято или она еще идет.');
  END IF;
  IF EXISTS (SELECT 1 FROM audits n WHERE n.repo = a.repo AND n.pr = a.pr AND n.id > a.id) THEN
    RETURN say(p_chat, 'После этой проверки были новые коммиты: решайте по свежему отчету.');
  END IF;
  UPDATE audits SET status = CASE p_action WHEN 'allow' THEN 'allowed' ELSE 'rejected' END, decided_by = who WHERE id = p_audit;
  INSERT INTO actions (audit_id, chat_id, action) VALUES (p_audit, p_chat, p_action);
  IF p_action = 'allow' THEN
    RETURN audit_state(p_audit, 'allowed', 'success', 'Разрешил тимлид: ' || who);
  END IF;
  RETURN audit_state(p_audit, 'rejected', 'failure', 'Блок оставил тимлид: ' || who);
END $$;
