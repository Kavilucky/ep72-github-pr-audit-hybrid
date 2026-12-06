"""Локальные проверки без Docker, GitHub и моделей (ответы подставные). Запуск: python test_core.py"""
import hashlib
import hmac
import json
import sys

import core
import service

RESULTS = []


def ok(name, cond, extra=""):
    RESULTS.append(bool(cond))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  {extra!r}"[:400]))


def patch(*lines, start=1):
    return f"@@ -0,0 +{start},{len(lines)} @@\n" + "\n".join("+" + x for x in lines)


def file(name, text, status="modified", changes=1):
    return {"filename": name, "status": status, "patch": text, "changes": changes}


# значения собираются из частей, чтобы в репозитории не лежали строки в настоящем формате ключей
AWS = "AKIA" + "Q" * 16
GH = "ghp_" + "a1B2" * 9
TG = "123456789" + ":" + "A" * 35
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"
PW = "s3cret-" + "value-9"

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# ---------- отбор файлов ----------
ok("lock-файл не отдается модели", core.skip_reason("web/package-lock.json") == "lock-файл")
ok("картинка не отдается модели", core.skip_reason("a/b.PNG") != "")
ok("node_modules и min.js не отдаются", core.skip_reason("node_modules/x/i.js") and core.skip_reason("static/app.min.js"))
ok("обычный код отдается", core.skip_reason("app/builder.py") == "" and core.skip_reason("distance/calc.py") == "")

# ---------- дифф ----------
P = "@@ -10,3 +10,4 @@ def total():\n a = 1\n-b = 2\n+b = 3\n+c = 4\n d = 5"
ok("номера добавленных строк", core.added_lines(P) == [(11, "b = 3"), (12, "c = 4")], core.added_lines(P))
two = patch("def a():", "    return 1", "def b():", "    return 2")
blocks = core.split_blocks("x.py", two)
ok("нарезка по функциям", len(blocks) == 2 and blocks[1]["lines"][0] == (3, "def b():"), blocks)
big = patch(*[f"    v{i} = {i}" for i in range(2000)])
blocks = core.split_blocks("x.py", big, 1000)
ok("большой кусок режется по размеру", len(blocks) > 10 and all(len(b["text"]) <= 1100 for b in blocks), len(blocks))
ok("при нарезке строки не теряются", sum(len(b["lines"]) for b in blocks) == 2000)
ok("контекст без изменений не отдается", core.split_blocks("x.py", "@@ -1,2 +1,2 @@\n a\n b") == [])

# ---------- 3000 строк с ошибкой в середине ----------
lines = [f"def f{i}():\n    return {i}" for i in range(750)]
body = "\n".join(lines).split("\n")
body[750] = "def divide(a):"
body[751] = "    return a / 0"
p = core.plan([file("big.py", patch(*body)), file("yarn.lock", patch(*["x"] * 1500))], {"max_blocks": 1000})
hit = [b for b in p["blocks"] if any("a / 0" in t for _, t in b["lines"])]
ok("ошибка в середине большого диффа попадает в отдельный блок", len(hit) == 1 and len(hit[0]["lines"]) == 2, len(hit))
ok("lock-файл в блоки не попал", all(b["file"] == "big.py" for b in p["blocks"]) and p["skipped"][0]["file"] == "yarn.lock")
p = core.plan([file("big.py", patch(*body))], {"max_blocks": 40})
ok("лимит блоков делает проверку неполной", len(p["blocks"]) == 40 and core.verdict([], p["gaps"])[0] == "pending", p["gaps"])

# ---------- секреты ----------
for name, text in [("ключ AWS", f"key = {AWS}"), ("токен GitHub", f"t: {GH}"), ("токен Telegram", f"BOT={TG}"), ("закрытый ключ", PEM),
                   ("пароль в строке подключения", f"url='postgres://app:{PW}@db:5432/x'"), ("пароль в коде", f'db_password = "{PW}"'),
                   ("значение в .env", f"API_KEY={PW}"), ("ключ в JSON", f'"client_secret": "{PW}"')]:
    found = core.scan_secrets("a.py", patch(text))
    ok(f"сканер: {name}", found and found[0]["severity"] == "critical", found)
    dump = json.dumps(found) + core.redact(text)
    value = next((v for v in (AWS, GH, TG, PW) if v in text), None)
    if value:
        ok(f"значение замаскировано: {name}", value not in dump, dump)
for text in ['password = os.environ["DB_PASSWORD"]', 'password = "${DB_PASSWORD}"', "API_KEY=${KEY}", 'token = "СМЕНИТЕ_НА_СЛУЧАЙНОЕ"',
             "POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}", 'password = ""', "def check_password(value):"]:
    ok(f"не секрет: {text}", core.scan_secrets("a.py", patch(text)) == [], core.scan_secrets("a.py", patch(text)))
ok("удаленная строка с ключом не считается", core.scan_secrets("a.py", f"@@ -1 +0,0 @@\n-{AWS}") == [])
for name in (".env", "cfg/.env.production", "deploy/server.pem", "id_rsa", "gcp/credentials.json"):
    ok(f"опасный файл: {name}", core.scan_secrets(name, "", "added")[0]["kind"] == "secret_file")
ok("образец .env.example не опасный файл", core.scan_secrets(".env.example", "", "added") == [])
ok("удаление .env не блокирует", core.scan_secrets(".env", "", "removed") == [])
ok("ключ в lock-файле тоже ловится", core.plan([file("yarn.lock", patch(AWS))])["findings"])
p = core.plan([file("a.py", patch(f'x = "{AWS}"', f'password = "{PW}"'))])
ok("модель получает дифф без секретов", p["blocks"] and AWS not in p["blocks"][0]["text"] and PW not in p["blocks"][0]["text"], p["blocks"])
p = core.plan([file("k.txt", patch(PEM, "MIIEow" + "B" * 40))])
ok("файл с закрытым ключом модели не отдается", p["blocks"] == [] and p["findings"])

# ---------- миграции ----------
for sql in ("DROP TABLE users;", "ALTER TABLE a DROP COLUMN b;", "TRUNCATE orders;", "DELETE FROM orders;",
            "UPDATE orders SET paid = true;", "ALTER TABLE a ADD COLUMN b int NOT NULL;"):
    ok(f"миграция: {sql}", core.scan_migration("m.sql", patch(sql)), sql)
for sql in ("ALTER TABLE a ADD COLUMN b int NOT NULL DEFAULT 0;", "DELETE FROM orders WHERE id = 1;", "-- DROP TABLE users;",
            "ALTER TABLE a ADD CONSTRAINT c CHECK (b IS NOT NULL);", "CREATE TABLE t (id int NOT NULL);"):
    ok(f"миграция не блокирует: {sql}", core.scan_migration("m.sql", patch(sql)) == [], core.scan_migration("m.sql", patch(sql)))
found = core.scan_migration("m.sql", patch("DELETE FROM orders", "WHERE id = 1;", "ALTER TABLE a", "  DROP COLUMN b;"))
ok("многострочные команды", len(found) == 1 and found[0]["line"] == 3, found)

# ---------- ответы модели ----------
block = core.split_blocks("a.py", patch("def pay(total):", "    return total - discount * 100"))[0]
good = json.dumps({"findings": [{"severity": "critical", "line": 2, "quote": "total - discount * 100", "message": "неверная формула"}]})
c, u = core.parse_model(good, block)
ok("находка с настоящей цитатой принята", len(c) == 1 and c[0]["line"] == 2 and u == [])
fake = json.dumps({"findings": [{"severity": "critical", "line": 9, "quote": "os.system(user_input)", "message": "инъекция"}]})
c, u = core.parse_model(fake, block)
ok("выдуманная цитата не блокирует", c == [] and u[0]["severity"] == "unconfirmed" and core.verdict(u, [])[0] == "success")
cm = core.split_blocks("a.py", patch("# старая ошибка здесь", "x = 1"))[0]
c, u = core.parse_model(json.dumps({"findings": [{"severity": "critical", "line": 1, "quote": "# старая ошибка здесь", "message": "падение"}]}), cm)
ok("цитата из комментария не блокирует", c == [] and u)
c, u = core.parse_model(json.dumps({"findings": [{"severity": "critical", "line": 2, "quote": "return total - discount * 100", "message": "что сломается"}]}), block)
ok("слова из подсказки вместо объяснения не блокируют", c == [] and u)
for bad in ("не JSON", "{}", '{"findings": "нет"}'):
    try:
        core.parse_model(bad, block)
        ok(f"кривой ответ отклонен: {bad}", False)
    except ValueError:
        ok(f"кривой ответ отклонен: {bad}", True)

# ---------- решение ----------
ok("чисто: success", core.verdict([], [])[0] == "success")
ok("секрет: failure даже при неполной проверке", core.verdict(core.scan_secrets("a", patch(AWS)), ["x"])[0] == "failure")
ok("неполная проверка: pending", core.verdict([], ["x"])[0] == "pending")
ok("auto_pass=false: pending", core.verdict([], [], False)[0] == "pending")

# ---------- вебхук ----------
SECRET = "test-" + "secret"
payload = {"action": "synchronize", "number": 7, "repository": {"full_name": "org/shop"},
           "pull_request": {"head": {"sha": "a" * 40}, "title": "fix", "user": {"login": "dev"}, "changed_files": 1}}


def sign(data):
    return "sha256=" + hmac.new(SECRET.encode(), data, hashlib.sha256).hexdigest()


raw = json.dumps(payload).encode()
r = service.read_event(raw, sign(raw), "pull_request", SECRET)
ok("правильная подпись принята", r["ok"] and r["job"]["sha"] == "a" * 40 and r["job"]["pr"] == 7, r)
ok("чужая подпись отклонена", not service.read_event(raw, "sha256=" + "0" * 64, "pull_request", SECRET)["ok"])
ok("измененное тело отклонено", not service.read_event(raw + b" ", sign(raw), "pull_request", SECRET)["ok"])
ok("без секрета все отклоняется", not service.read_event(raw, sign(raw), "pull_request", "")["ok"])
ok("кириллица в подписи не роняет", not service.read_event(raw, "sha256=привет", "pull_request", SECRET)["ok"])
ok("другое событие пропускается", not service.read_event(raw, sign(raw), "push", SECRET)["ok"])
closed = json.dumps({**payload, "action": "closed"}).encode()
ok("закрытие PR пропускается", not service.read_event(closed, sign(closed), "pull_request", SECRET)["ok"])

# ---------- получение файлов и разбор ----------
JOB = r["job"]


def api_ok(path, payload=None, shas=iter(())):
    if path.endswith("/pulls/7"):
        return {"head": {"sha": "a" * 40}, "changed_files": 150}
    page = int(path.rsplit("=", 1)[1])
    return [file(f"f{page}_{i}.py", patch("x = 1")) for i in range(100 if page == 1 else 50)]


files, total = service.fetch_files(JOB, api_ok)
ok("файлы читаются постранично", len(files) == 150 and total == 150)
heads = iter(["a" * 40, "b" * 40])


def api_moved(path, payload=None):
    return {"head": {"sha": next(heads)}, "changed_files": 0} if path.endswith("/pulls/7") else []


res = service.audit(JOB, fetch=lambda j: service.fetch_files(j, api_moved), model=lambda p: '{"findings": []}')
ok("ветка изменилась во время чтения: не success", res["verdict"] == "pending" and "изменилась" in res["gaps"][0], res)
clean = lambda j: ([file("a.py", patch("x = 1"))], 1)
ok("чистый PR проходит", service.audit(JOB, fetch=clean, model=lambda p: '{"findings": []}')["verdict"] == "success")


def down(prompt):
    raise OSError("нет модели")


ok("модель недоступна: не success", service.audit(JOB, fetch=clean, model=down)["verdict"] == "pending")


def broken(job):
    raise OSError("сеть")


ok("GitHub недоступен: не success", service.audit(JOB, fetch=broken, model=down)["verdict"] == "pending")
ok("получены не все файлы: не success",
   service.audit(JOB, fetch=lambda j: (clean(j)[0], 5), model=lambda p: '{"findings": []}')["verdict"] == "pending")
ok("пустой список файлов: не success", service.audit(JOB, fetch=lambda j: ([], 0), model=down)["verdict"] == "pending")
ok("код без диффа: не success",
   service.audit(JOB, fetch=lambda j: ([file("a.py", "", "modified", 900)], 1), model=down)["verdict"] == "pending")
ok("переименование без правок не мешает",
   service.audit(JOB, fetch=lambda j: ([file("a.py", "", "renamed", 0)], 1), model=down)["verdict"] == "success")
res = service.audit(JOB, fetch=lambda j: ([file("a.py", patch(f'token = "{PW}"'))], 1), model=lambda p: '{"findings": []}')
ok("секрет блокирует, даже когда модель говорит «чисто»", res["verdict"] == "failure" and PW not in json.dumps(res), res)

# ---------- статус и отчет ----------
calls = []
state = {"event": "review", "audit_id": 5, "repo": "org/shop", "pr": 7, "sha": "a" * 40, "title": "fix", "author": "dev",
         "summary": "Блок", "findings": core.scan_secrets("a.py", patch(AWS)), "gaps": [], "skipped": [], "staff": [11],
         "set_status": {"state": "failure", "description": "Блок"}}
out = service.apply(state, lambda path, body=None: calls.append((path, body)))
ok("статус ставится на нужный коммит", calls[0][0] == "/repos/org/shop/statuses/" + "a" * 40 and calls[0][1]["context"] == "pr-audit", calls)
kb = out["messages"][0]["body"]["reply_markup"]["inline_keyboard"][0]
ok("в отчете кнопки тимлида", [b["callback_data"] for b in kb] == ["a:allow:5", "a:block:5"])
ok("в отчете нет значения ключа и есть просьба перевыпустить",
   AWS not in out["messages"][0]["body"]["text"] and "перевыпустите" in out["messages"][0]["body"]["text"])


def no_api(path, body=None):
    raise OSError("403")


out = service.apply(state, no_api)
ok("неудача статуса видна тимлиду", out["status_error"] and len(out["messages"]) == 2)
calls.clear()
service.apply({**state, "sha": "../../x"}, lambda path, body=None: calls.append(path))
ok("плохой sha не уходит в API", calls == [])
passed = core.card({**state, "event": "passed", "findings": []})
ok("для чистого PR кнопок нет", "reply_markup" not in passed[0]["body"])
long = core.card({**state, "findings": state["findings"] * 100})
ok("отчет не длиннее лимита сообщения", len(long[0]["body"]["text"]) <= 3900)
ok("ответ без проверки отдает только реплику", core.card({"event": "none", "replies": [{"chat_id": 1, "text": "т"}]})[0]["body"]["text"] == "т")

print(f"\n{sum(RESULTS)}/{len(RESULTS)}")
sys.exit(0 if all(RESULTS) else 1)
