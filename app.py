#!/usr/bin/env python3
"""Веб-сервер прототипа НЦИС-КВЭ. Только стандартная библиотека Python 3.10+.

Запуск:  python3 app.py            (http://127.0.0.1:8080)
Данные:  папка data/ (база SQLite и файлы). При первом запуске создаются демо-данные.
"""
import csv
import io
import os
import secrets
import sys
import time
import traceback
from email.parser import BytesParser
from email.policy import HTTP
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import seed
import services as sv
import views

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("NCIS_DATA", os.path.join(HERE, "data"))
PORT = int(os.environ.get("NCIS_PORT", "8080"))
SESSION_TTL = 30 * 60
MAX_BODY = sv.MAX_FILE + 1024 * 1024

SESSIONS = {}      # token -> {user_id, csrf, mfa_code, mfa_ok, flash, seen}


class Handler(BaseHTTPRequestHandler):
    svc = None

    # ------------------------------------------------------------------ вспомогательное
    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (time.strftime("%H:%M:%S"), fmt % args))     # технический журнал

    def session(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        token = cookie["sid"].value if "sid" in cookie else None
        s = SESSIONS.get(token)
        if s and time.time() - s["seen"] > SESSION_TTL:
            SESSIONS.pop(token, None)
            return None, None
        if s:
            s["seen"] = time.time()
        return token, s

    def current_user(self, s):
        if not s or not s["mfa_ok"]:
            return None
        u = self.svc.user(s["user_id"])
        return u if u and u["active"] else None

    def reply(self, status, body, ctype="text/html; charset=utf-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, headers=()):
        self.send_response(303)
        self.send_header("Location", location)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def page(self, title, user, s, body, status=200):
        flash, s["flash"] = s.get("flash"), None
        self.reply(status, views.layout(title, user, body, flash, s["csrf"]))

    def read_form(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > MAX_BODY:
            raise sv.AppError("Слишком большой запрос.")
        raw = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        fields, files = {}, {}
        if ctype.startswith("multipart/form-data"):
            msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw)
            for part in msg.iter_parts():
                name = part.get_param("name", header="content-disposition")
                filename = part.get_filename()
                payload = part.get_payload(decode=True) or b""
                if filename is not None:
                    # имя файла приходит в UTF-8
                    files[name] = (filename.encode("utf-8", "surrogateescape").decode("utf-8", "replace"), payload)
                else:
                    fields[name] = payload.decode("utf-8", "replace")
        else:
            fields = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True).items()}
        return fields, files

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        try:
            with self.svc.lock:
                self.route_get()
        except sv.Denied as err:
            self.error_page(403, str(err))
        except sv.AppError as err:
            self.error_page(400, str(err))
        except Exception:
            traceback.print_exc()
            self.error_page(500, "Внутренняя ошибка. Подробности записаны в технический журнал.")

    def error_page(self, status, text):
        _, s = self.session()
        user = self.current_user(s) if s else None
        self.reply(status, views.layout("Ошибка", user, f'<h1>Ошибка {status}</h1><p class="flash bad">{views.e(text)}</p><p><a href="/">На главную</a></p>',
                                        None, s["csrf"] if s else ""))

    def route_get(self):
        path = urlsplit(self.path).path
        if path == "/health":
            self.svc.one("SELECT 1")
            return self.reply(200, '{"status":"ok"}', "application/json")
        if path == "/static/style.css":
            with open(os.path.join(HERE, "static", "style.css"), "rb") as f:
                return self.reply(200, f.read(), "text/css; charset=utf-8")
        _, s = self.session()
        user = self.current_user(s)
        if path == "/login":
            return self.reply(200, views.login_page())
        if path == "/mfa" and s and not s["mfa_ok"]:
            return self.reply(200, views.mfa_page())
        if not user:
            return self.redirect("/login")
        svc = self.svc
        parts = path.strip("/").split("/")
        if path == "/":
            return self.page("Проекты", user, s, views.dashboard(svc, user))
        if path == "/projects/new":
            svc.need_role(user, "customer")
            return self.page("Новый проект", user, s, views.new_project(svc, s["csrf"]))
        if parts[0] == "project" and len(parts) == 2:
            p = svc.project(user, int_or_404(parts[1]))
            return self.page(p["code"], user, s, views.project_page(svc, user, p, s["csrf"]))
        if parts[0] == "remark" and len(parts) == 2:
            r, p, sec = svc._remark(int_or_404(parts[1]))
            svc.project(user, p["id"], content=True)
            if (user["role"] == "customer" and r["status"] == "подготовлено") or (user["role"] == "expert" and sec["expert_id"] != user["id"]):
                raise sv.Denied("Замечание не найдено или нет доступа.")
            return self.page(f"Замечание {r['id']}", user, s, views.remark_page(svc, user, r, p, sec, s["csrf"]))
        if parts[0] == "doc" and len(parts) == 2:
            d, data = svc.read_document(user, int_or_404(parts[1]))
            return self.reply(200, data, "application/octet-stream",
                              [("Content-Disposition", f"attachment; filename*=UTF-8''{quote(d['filename'])}")])
        if path == "/users":
            svc.need_role(user, "sysadmin", "org_admin")
            return self.page("Пользователи", user, s, views.users_page(svc, user, s["csrf"]))
        if path == "/reports":
            return self.page("Отчёты", user, s, views.reports_page(svc, user))
        if path == "/reports.csv":
            data = svc.report(user)
            rows = [["раздел отчёта", "значения"]]
            for key, items in data.items():
                rows += [[key] + list(item) for item in items]
            svc.log(user, "выгрузка отчёта", "report")
            svc.con.commit()
            return self.send_csv("report.csv", rows)
        if path == "/audit":
            return self.page("Журнал аудита", user, s, views.audit_page(svc, user))
        if path == "/audit.csv":
            rows = [["id", "время", "пользователь", "действие", "объект", "подробности", "хеш"]]
            rows += [[a["id"], a["at"], a["user_name"], a["action"], a["object"], a["details"], a["hash"]] for a in svc.audit_rows(user, 100000)]
            svc.log(user, "выгрузка журнала аудита", "audit")
            svc.con.commit()
            return self.send_csv("audit.csv", rows)
        if path == "/portal":
            return self.page("Обмен с Порталом", user, s, views.portal_page(svc, user, s["csrf"]))
        self.error_page(404, "Страница не найдена.")

    def send_csv(self, name, rows):
        out = io.StringIO()
        writer = csv.writer(out, delimiter=";")
        for row in rows:
            # защита от формул при открытии в табличном редакторе
            writer.writerow(["'" + str(c) if str(c).startswith(("=", "+", "-", "@")) else c for c in row])
        self.reply(200, out.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", [("Content-Disposition", f"attachment; filename={name}")])

    # ------------------------------------------------------------------ POST
    def do_POST(self):
        path = urlsplit(self.path).path
        token, s = self.session()
        back = "/"
        try:
            fields, files = self.read_form()
            if path == "/login":
                return self.login(fields)
            if not s:
                return self.redirect("/login")
            if path == "/mfa":
                return self.mfa(s, fields)
            user = self.current_user(s)
            if not user:
                return self.redirect("/login")
            if not secrets.compare_digest(fields.get("csrf", ""), s["csrf"]):
                raise sv.Denied("Форма устарела, обновите страницу.")
            if path == "/logout":
                SESSIONS.pop(token, None)
                self.svc.log(user, "выход", f"user:{user['id']}")
                self.svc.con.commit()
                return self.redirect("/login", [("Set-Cookie", "sid=; Max-Age=0; Path=/")])
            referer = urlsplit(self.headers.get("Referer", "/")).path or "/"
            back = referer
            with self.svc.lock:
                back, message = self.action(user, path, fields, files, referer)
            s["flash"] = ("ok", message)
        except sv.AppError as err:
            if s:
                s["flash"] = ("bad", str(err))
        except (ValueError, KeyError):
            if s:
                s["flash"] = ("bad", "Проверьте заполнение формы.")
        except Exception:
            traceback.print_exc()
            if s:
                s["flash"] = ("bad", "Внутренняя ошибка. Подробности в техническом журнале.")
        self.redirect(back)

    def action(self, user, path, f, files, referer):
        svc = self.svc
        parts = path.strip("/").split("/")
        if path == "/projects/new":
            pid = svc.create_project(user, f["name"], f["customer_name"], f["designer"], f["location"], f["stage"], f["kind"], int(f["org_id"]))
            return f"/project/{pid}", "Карточка проекта создана. Загрузите документы и подайте на экспертизу."
        if parts[0] == "project" and len(parts) == 3:
            pid, what = int(parts[1]), parts[2]
            back = f"/project/{pid}"
            if what == "upload":
                name, data = files["file"]
                svc.upload(user, pid, f["doc_type"], name, data, f["classification"])
                return back, "Файл загружен, версия и контрольная сумма зафиксированы."
            if what == "submit":
                ok = svc.submit(user, pid)
                return back, "Проект подан на экспертизу." if ok else "Пакет неполный: проект возвращён на доукомплектование."
            if what == "accept":
                svc.accept(user, pid, int(f["lead_id"]), f["deadline"])
                return back, "Проект принят в работу."
            if what == "assign":
                svc.assign_section(user, pid, f["name"], int(f["expert_id"]), f["basis"], f["due"])
                return back, "Эксперт назначен."
            if what == "conclusion":
                svc.form_conclusion(user, pid)
                return back, "Сводное заключение сформировано и передано на подпись."
        if parts[0] == "section" and len(parts) == 3:
            sid = int(parts[1])
            if parts[2] == "remark":
                rid = svc.create_remark(user, sid, int(f["doc_id"]), f.get("sheet", ""), f["text"], f["basis"], f["category"], f["due"])
                return f"/remark/{rid}", "Замечание подготовлено. Направьте его заказчику."
            if parts[2] == "close":
                svc.close_section(user, sid, f["result"])
                return referer, "Раздел закрыт."
        if parts[0] == "remark" and len(parts) == 3:
            rid, what = int(parts[1]), parts[2]
            back = f"/remark/{rid}"
            if what == "send":
                svc.send_remark(user, rid)
            elif what == "answer":
                svc.answer_remark(user, rid, f["text"], int(f["doc_id"]) if f.get("doc_id") else None)
            elif what in ("accept", "reject"):
                svc.decide_remark(user, rid, what == "accept", f.get("text", ""))
            elif what == "close":
                svc.close_remark(user, rid)
            return back, "Статус замечания обновлён."
        if parts[0] == "conclusion" and parts[2:] == ["sign"]:
            svc.sign(user, int(parts[1]))
            return referer, "Заключение подписано и поставлено в очередь отправки на Портал."
        if path == "/users/create":
            org = int(f["org_id"]) if f.get("org_id") else None
            svc.create_user(user, org, f["login"], f["name"], f["role"], f["password"],
                            f.get("conflicts", ""), f.get("attest_sections", ""), f.get("attest_until", ""))
            return "/users", "Учётная запись создана."
        if parts[0] == "users" and parts[2:] == ["toggle"]:
            uid = int(parts[1])
            target = svc.user(uid)
            svc.set_active(user, uid, not (target and target["active"]))
            return "/users", "Состояние учётной записи изменено."
        if path == "/portal/send":
            sent, failed = svc.process_outbox(user)
            return "/portal", f"Доставлено: {sent}, с ошибкой: {failed}."
        if path == "/portal/toggle":
            svc.need_role(user, "sysadmin")
            svc.portal.fail = not svc.portal.fail
            svc.log(user, "изменён режим тестового Портала", "portal", "сбой" if svc.portal.fail else "норма")
            svc.con.commit()
            return "/portal", "Режим тестового Портала изменён."
        raise sv.AppError("Неизвестное действие.")

    def login(self, f):
        user = self.svc.authenticate(f.get("login"), f.get("password"))
        if not user:
            time.sleep(0.5)
            return self.reply(200, views.login_page(("bad", "Неверный логин или пароль.")))
        token = secrets.token_urlsafe(32)
        s = {"user_id": user["id"], "csrf": secrets.token_urlsafe(24), "mfa_ok": user["role"] not in sv.PRIVILEGED,
             "mfa_code": "", "tries": 0, "flash": None, "seen": time.time()}
        SESSIONS[token] = s
        cookie = [("Set-Cookie", f"sid={token}; HttpOnly; SameSite=Strict; Path=/")]
        if s["mfa_ok"]:
            return self.redirect("/", cookie)
        s["mfa_code"] = f"{secrets.randbelow(1_000_000):06d}"
        print(f"\n=== КОД ВТОРОГО ФАКТОРА для {user['login']}: {s['mfa_code']} ===\n", flush=True)
        return self.redirect("/mfa", cookie)

    def mfa(self, s, f):
        s["tries"] += 1
        if s["tries"] > 5:
            s["mfa_code"] = ""
            return self.reply(200, views.login_page(("bad", "Слишком много попыток. Войдите заново.")))
        if s["mfa_code"] and secrets.compare_digest(f.get("code", "").strip(), s["mfa_code"]):
            s["mfa_ok"], s["mfa_code"] = True, ""
            self.svc.log(self.svc.user(s["user_id"]), "второй фактор подтверждён", f"user:{s['user_id']}")
            self.svc.con.commit()
            return self.redirect("/")
        return self.reply(200, views.mfa_page(("bad", "Неверный код.")))


def int_or_404(value):
    if not value.isdigit():
        raise sv.Denied("Страница не найдена.")
    return int(value)


def create_server(data_dir=DATA, port=PORT, demo=True):
    os.makedirs(data_dir, exist_ok=True)
    svc = sv.Service(os.path.join(data_dir, "ncis.db"), os.path.join(data_dir, "files"))
    if demo and not svc.one("SELECT 1 FROM users"):
        seed.fill(svc)
        print("Созданы демонстрационные данные.")
    Handler.svc = svc
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    server = create_server()
    print(f"НЦИС-КВЭ (прототип): http://127.0.0.1:{PORT}\nКоды второго фактора будут выводиться здесь.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено.")
