"""Испытания по критериям приёмки ТЗ (раздел 11). Запуск: python3 -m unittest discover -s tests -v"""
import http.cookiejar
import io
import os
import re
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app          # noqa: E402
import backup       # noqa: E402
import seed         # noqa: E402
import services as sv   # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = os.path.join(self.tmp.name, "data")
        os.makedirs(self.data)
        self.svc = sv.Service(os.path.join(self.data, "ncis.db"), os.path.join(self.data, "files"))
        seed.fill(self.svc)

    def tearDown(self):
        self.svc.con.close()
        self.tmp.cleanup()

    def u(self, login):
        return self.svc.one("SELECT * FROM users WHERE login=?", login)

    def pid(self, name):
        return self.svc.one("SELECT id FROM projects WHERE name LIKE ?", name + "%")["id"]

    def new_project(self, upload=("Пояснительная записка", "Проектная документация", "Смета")):
        customer = self.u("customer")
        org = self.svc.one("SELECT id FROM orgs ORDER BY id")["id"]
        pid = self.svc.create_project(customer, "Тестовый объект", "ТОО «Новый Заказчик»", "ТОО «Тест-Проект»", "г. Астана", "ПСД", sv.KINDS[0], org)
        for t in upload:
            self.svc.upload(customer, pid, t, "file.txt", f"{t} для {pid}".encode(), "конфиденциальные")
        return pid


class EndToEnd(Base):
    def test_full_scenario_from_registration_to_signed_conclusion(self):
        s, customer, admin, lead, expert, signer = (self.svc, self.u("customer"), self.u("alpha.admin"), self.u("alpha.lead"),
                                                    self.u("alpha.expert1"), self.u("alpha.signer"))
        pid = self.new_project()
        self.assertTrue(s.submit(customer, pid))
        s.accept(admin, pid, lead["id"], seed.days(20))
        s.assign_section(lead, pid, "Конструктивные решения", expert["id"], "Приказ", seed.days(5))
        section = s.one("SELECT * FROM sections WHERE project_id=?", pid)
        doc = [d for d in s.latest_docs(pid) if d["doc_type"] == "Проектная документация"][0]
        rid = s.create_remark(expert, section["id"], doc["id"], "лист 1", "Замечание", "Норма", "существенное", seed.days(3))
        with self.assertRaises(sv.AppError):                       # раздел нельзя закрыть с открытым замечанием
            s.close_section(expert, section["id"], "результат")
        s.send_remark(expert, rid)
        v2 = s.upload(customer, pid, "Проектная документация", "v2.txt", b"version two", "внутренние")
        with self.assertRaises(sv.AppError):                       # старую версию приложить нельзя
            s.answer_remark(customer, rid, "ответ", doc["id"])
        s.answer_remark(customer, rid, "исправлено", v2)
        s.decide_remark(expert, rid, False, "не всё")
        s.answer_remark(customer, rid, "исправлено полностью", v2)
        s.decide_remark(expert, rid, True)
        s.close_remark(expert, rid)
        with self.assertRaises(sv.AppError):                       # без закрытых разделов нет заключения
            s.form_conclusion(lead, pid)
        s.close_section(expert, section["id"], "положительный")
        cid = s.form_conclusion(lead, pid)
        s.sign(signer, cid)
        c = s.one("SELECT * FROM conclusions WHERE id=?", cid)
        self.assertTrue(s.verify_conclusion(c))
        self.assertEqual(s.one("SELECT status FROM projects WHERE id=?", pid)["status"], "signed")
        self.assertEqual(s.one("SELECT COUNT(*) n FROM outbox WHERE project_id=?", pid)["n"], 1)
        history = [r["action"] for r in s.all("SELECT action FROM remark_events WHERE remark_id=? ORDER BY id", rid)]
        self.assertEqual(history, ["подготовлено", "направлено", "ответ получен", "не принято", "ответ получен", "принято", "закрыто"])
        new_cid = s.form_conclusion(lead, pid)                     # исправление — только новой версией
        self.assertEqual(s.one("SELECT version FROM conclusions WHERE id=?", new_cid)["version"], 2)


class Isolation(Base):
    def test_other_organisation_cannot_see_or_touch_project(self):
        p_alpha = self.pid("Поликлиника")
        for login in ("beta.admin", "beta.lead", "beta.expert", "beta.signer", "customer2"):
            user = self.u(login)
            self.assertNotIn(p_alpha, [p["id"] for p in self.svc.projects(user)], login)
            with self.assertRaises(sv.Denied):
                self.svc.project(user, p_alpha)
            doc = self.svc.latest_docs(p_alpha)[0]
            with self.assertRaises(sv.Denied):
                self.svc.read_document(user, doc["id"])
        with self.assertRaises(sv.Denied):
            self.svc.accept(self.u("beta.admin"), p_alpha, self.u("beta.lead")["id"], seed.days(5))

    def test_operator_and_auditor_have_no_access_to_materials(self):
        p = self.svc.project(self.u("operator"), self.pid("Поликлиника"))
        doc = self.svc.latest_docs(p["id"])[0]
        for login in ("operator", "auditor"):
            self.assertFalse(self.svc.can_content(self.u(login), p))
            with self.assertRaises(sv.Denied):
                self.svc.read_document(self.u(login), doc["id"])

    def test_expert_sees_only_assigned_projects(self):
        visible = [p["id"] for p in self.svc.projects(self.u("alpha.expert2"))]
        self.assertIn(self.pid("Поликлиника"), visible)
        self.assertNotIn(self.pid("Жилой"), visible)


class Rules(Base):
    def test_incomplete_package_is_returned(self):
        pid = self.new_project(upload=("Пояснительная записка",))
        self.assertFalse(self.svc.submit(self.u("customer"), pid))
        p = self.svc.one("SELECT * FROM projects WHERE id=?", pid)
        self.assertEqual(p["status"], "returned")
        self.assertIn("Смета", p["check_note"])

    def test_file_checks(self):
        pid = self.new_project(upload=())
        customer = self.u("customer")
        for name, data in (("virus.exe", b"x"), ("empty.txt", b""), ("eicar.txt", b"..." + sv.EICAR), ("big.txt", b"0" * (sv.MAX_FILE + 1))):
            with self.assertRaises(sv.AppError, msg=name):
                self.svc.upload(customer, pid, "Смета", name, data, "внутренние")

    def test_conflict_of_interest_and_attestation(self):
        lead, pid = self.u("alpha.lead"), self.pid("Поликлиника")
        with self.assertRaisesRegex(sv.AppError, "Конфликт интересов"):
            self.svc.assign_section(lead, pid, "Пожарная безопасность", self.u("alpha.expert3")["id"], "Приказ", seed.days(5))
        with self.assertRaisesRegex(sv.AppError, "аттестата"):
            self.svc.assign_section(lead, pid, "Пожарная безопасность", self.u("alpha.expert2")["id"], "Приказ", seed.days(5))

    def test_audit_and_signed_conclusion_are_immutable(self):
        self.assertTrue(self.svc.verify_audit())
        for sql in ("UPDATE audit SET action='x' WHERE id=1", "DELETE FROM audit WHERE id=1",
                    "UPDATE remark_events SET text='x' WHERE id=1", "UPDATE conclusions SET text='x' WHERE signature IS NOT NULL"):
            with self.assertRaises(sqlite3.DatabaseError, msg=sql):
                self.svc.con.execute(sql)
        self.svc.con.rollback()

    def test_tampering_is_detected(self):
        self.svc.con.execute("DROP TRIGGER audit_no_update")       # имитация прямого вмешательства в базу
        self.svc.con.execute("UPDATE audit SET details='подделка' WHERE id=3")
        self.assertFalse(self.svc.verify_audit())

    def test_portal_failure_and_retry(self):
        operator = self.u("operator")
        row = self.svc.one("SELECT * FROM outbox")
        self.assertEqual((row["status"], row["attempts"]), ("ошибка", 1))
        self.assertEqual(self.svc.process_outbox(operator), (1, 0))
        row = self.svc.one("SELECT * FROM outbox")
        self.assertEqual((row["status"], row["attempts"]), ("доставлено", 2))
        self.assertTrue(row["response"].startswith("КВИТАНЦИЯ-ТЕСТ-"))

    def test_backup_and_restore(self):
        archive = backup.create(self.data, os.path.join(self.tmp.name, "backups"))
        target = os.path.join(self.tmp.name, "restored")
        backup.restore(archive, target)
        restored = sv.Service(os.path.join(target, "ncis.db"), os.path.join(target, "files"))
        self.assertEqual(restored.one("SELECT COUNT(*) n FROM projects")["n"], 3)
        self.assertTrue(restored.verify_audit())
        restored.con.close()


class Web(unittest.TestCase):
    """Проверка веб-интерфейса: вход, второй фактор, CSRF, отказ в доступе."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        with redirect_stdout(io.StringIO()):
            self.server = app.create_server(self.tmp.name, 0)
        app.Handler.log_message = lambda *a: None
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        app.Handler.svc.con.close()
        self.tmp.cleanup()

    def client(self):
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, client, path, data=None):
        body = urllib.parse.urlencode(data).encode() if data is not None else None
        try:
            with client.open(self.base + path, body, timeout=10) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8", "replace")

    def test_login_mfa_csrf_and_forbidden(self):
        anon = self.client()
        self.assertIn("Вход в систему", self.call(anon, "/audit")[1])
        self.assertIn("Неверный логин", self.call(anon, "/login", {"login": "customer", "password": "bad"})[1])

        admin = self.client()
        out = io.StringIO()
        with redirect_stdout(out):
            _, page = self.call(admin, "/login", {"login": "alpha.admin", "password": seed.PASSWORD})
        self.assertIn("Второй фактор", page)
        self.assertIn("Вход в систему", self.call(admin, "/users")[1])           # без кода доступа нет
        code = re.search(r": (\d{6}) ===", out.getvalue()).group(1)
        self.assertIn("Экспертные дела", self.call(admin, "/mfa", {"code": code})[1])
        _, users = self.call(admin, "/users")
        self.assertNotIn("beta.admin", users)                                     # чужая организация не видна

        expert = self.client()
        self.call(expert, "/login", {"login": "beta.expert", "password": seed.PASSWORD})
        self.assertEqual(self.call(expert, "/project/1")[0], 403)
        self.assertEqual(self.call(expert, "/doc/1")[0], 403)
        self.assertEqual(self.call(expert, "/audit")[0], 403)

        customer = self.client()
        self.call(customer, "/login", {"login": "customer", "password": seed.PASSWORD})
        before = app.Handler.svc.one("SELECT COUNT(*) n FROM projects")["n"]
        self.call(customer, "/projects/new", {"name": "x", "csrf": "wrong"})
        self.assertEqual(app.Handler.svc.one("SELECT COUNT(*) n FROM projects")["n"], before)
        self.assertEqual(self.call(customer, "/health")[0], 200)


if __name__ == "__main__":
    unittest.main()
