"""Сервис проверки pull request (эпизод 72, пример). Порт наружу не публикуется: сервис видит только n8n.

POST /webhook  сырое тело вебхука + X-Hub-Signature-256, X-GitHub-Event  -> {"ok": true, "job": {...}}
POST /audit    {"job": {...}, "audit_id": 1}                              -> находки и решение
POST /apply    {"state": {...}}                                           -> ставит статус коммита, отдает сообщения Telegram
GET  /health
"""
import hashlib
import hmac
import json
import os
import re
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import core

MAX_BODY = 5 * 1024 * 1024
API = "https://api.github.com"
OLLAMA = os.environ.get("OLLAMA_URL", "http://ollama:11434")
MODEL = os.environ.get("MODEL", "qwen2.5-coder:7b")
STATUS_CONTEXT = os.environ.get("STATUS_CONTEXT", "pr-audit")
ACTIONS = ("opened", "synchronize", "reopened", "ready_for_review")
REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
SHA = re.compile(r"[0-9a-f]{40}")
STATES = ("pending", "success", "failure", "error")

_model_lock = threading.Lock()


def number(name, default):
    try:
        return max(1, int(os.environ.get(name) or default))
    except ValueError:
        return default


def verify_signature(body, header, secret):
    if not secret or not header:
        return False
    good = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(good.encode("utf-8"), str(header).encode("utf-8"))


def read_event(body, signature, event, secret):
    """Проверяет подпись и достает из вебхука только нужные поля."""
    if not verify_signature(body, signature, secret):
        return {"ok": False, "skip": "подпись не сошлась"}
    if event != "pull_request":
        return {"ok": False, "skip": "событие не pull_request"}
    try:
        data = json.loads(body)
        pr = data["pull_request"]
        job = {"repo": data["repository"]["full_name"], "pr": int(data["number"]), "sha": pr["head"]["sha"],
               "title": core.redact(str(pr.get("title") or ""))[:200], "author": str((pr.get("user") or {}).get("login") or "")[:80],
               "changed_files": int(pr.get("changed_files") or 0)}
    except (ValueError, KeyError, TypeError):
        return {"ok": False, "skip": "не разобрать тело: тип содержимого вебхука должен быть application/json"}
    if data.get("action") not in ACTIONS:
        return {"ok": False, "skip": "действие не требует проверки"}
    if not REPO.fullmatch(job["repo"]) or not SHA.fullmatch(job["sha"]):
        return {"ok": False, "skip": "странное имя репозитория или sha"}
    return {"ok": True, "job": job}


def github(path, payload=None):
    """Запрос к GitHub API. Токен в тексты ошибок и журнал не попадает."""
    req = urllib.request.Request(API + path, None if payload is None else json.dumps(payload).encode("utf-8"), {
        "Authorization": "Bearer " + os.environ["GITHUB_TOKEN"], "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "pr-audit-bot", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def fetch_files(job, api=github):
    """Файлы pull request. Голова ветки сверяется до и после: иначе чужой дифф получил бы статус этого коммита."""
    base = f"/repos/{job['repo']}/pulls/{job['pr']}"

    def head():
        info = api(base)
        if info["head"]["sha"] != job["sha"]:
            raise ValueError("ветка изменилась, этот коммит уже не последний")
        return info

    total = int(head().get("changed_files") or 0)
    files = []
    for page in range(1, 31):                       # GitHub отдает не больше 3000 файлов
        part = api(f"{base}/files?per_page=100&page={page}")
        files += part
        if len(part) < 100:
            break
    head()
    return files, max(total, int(job.get("changed_files") or 0))


def ask(prompt):
    num_ctx = number("NUM_CTX", 8192)
    payload = {"model": MODEL, "prompt": prompt, "format": "json", "stream": False,
               "options": {"temperature": 0, "num_ctx": num_ctx}}
    req = urllib.request.Request(f"{OLLAMA}/api/generate", json.dumps(payload).encode("utf-8"), {"Content-Type": "application/json"})
    with _model_lock, urllib.request.urlopen(req, timeout=number("MODEL_TIMEOUT", 600)) as r:
        data = json.loads(r.read())
    if int(data.get("prompt_eval_count") or 0) >= num_ctx - 64 or data.get("done_reason") == "length":
        raise ValueError("фрагмент или ответ не поместился в окно контекста")
    return data.get("response", "")


def audit(job, fetch=fetch_files, model=ask):
    """Никогда не бросает исключение: любая неудача делает проверку неполной, а не успешной."""
    result = {"findings": [], "gaps": [], "skipped": [], "blocks": 0}
    try:
        files, total = fetch(job)
        p = core.plan(files, {"block_chars": number("BLOCK_CHARS", 5000), "max_blocks": number("MAX_BLOCKS", 40)})
        result.update(findings=p["findings"], gaps=p["gaps"], skipped=p["skipped"], blocks=len(p["blocks"]))
        if total > len(files):
            result["gaps"].append(f"файлов в pull request {total}, получено {len(files)}")
        if not files:
            result["gaps"].append("GitHub не вернул ни одного файла")
        failed = 0
        for block in p["blocks"]:
            try:
                good, unconfirmed = core.parse_model(model(core.prompt_for(block)), block)
                result["findings"] += good + unconfirmed
                failed = 0
            except Exception as e:
                failed += 1
                result["gaps"].append(f"{block['file']}: модель не разобрала фрагмент ({type(e).__name__})")
                if failed >= 3:
                    result["gaps"].append("модель не отвечает, остальные фрагменты не проверены")
                    break
    except ValueError as e:
        result["gaps"].append(str(e)[:200])
    except Exception as e:
        result["gaps"].append(f"не получить файлы из GitHub ({type(e).__name__})")
    result["verdict"], result["summary"] = core.verdict(result["findings"], result["gaps"])
    result["findings"] = result["findings"][:200]
    result["gaps"] = result["gaps"][:20]
    result["skipped"] = result["skipped"][:200]
    return result


def apply(state, api=github):
    """Ставит статус коммита, если база этого просит. Неудача не молчит: об этом пишется в сообщении."""
    state = state or {}
    want, warning = state.get("set_status"), ""
    if want:
        try:
            if not (REPO.fullmatch(str(state.get("repo"))) and SHA.fullmatch(str(state.get("sha"))) and want.get("state") in STATES):
                raise ValueError("плохие данные статуса")
            api(f"/repos/{state['repo']}/statuses/{state['sha']}",
                {"state": want["state"], "context": STATUS_CONTEXT, "description": str(want.get("description") or "")[:140]})
        except Exception as e:
            warning = f"Статус в GitHub не поставлен ({type(e).__name__}): проверьте токен и права."
    messages = core.card(state)
    if warning:
        for chat in state.get("staff") or []:
            messages.append({"method": "sendMessage", "body": {"chat_id": chat, "text": f"{state.get('repo')} #{state.get('pr')}: {warning}"}})
    return {"messages": messages, "status_error": warning}


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200 if self.path == "/health" else 404, {"ok": self.path == "/health"})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        if not 0 < size <= MAX_BODY:
            return self.reply(413, {"error": "слишком большой или пустой запрос"})
        raw = self.rfile.read(size)
        try:
            if self.path == "/webhook":
                return self.reply(200, read_event(raw, self.headers.get("X-Hub-Signature-256"),
                                                  self.headers.get("X-GitHub-Event"), os.environ.get("WEBHOOK_SECRET", "")))
            body = json.loads(raw)
            if self.path == "/audit":
                return self.reply(200, audit(body.get("job")))
            if self.path == "/apply":
                return self.reply(200, apply(body.get("state")))
            return self.reply(404, {"error": "нет такого пути"})
        except ValueError as e:
            return self.reply(400, {"error": str(e)[:200]})
        except Exception as e:
            return self.reply(500, {"error": type(e).__name__})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT") or 9000)), Handler).serve_forever()
