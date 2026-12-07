"""Бизнес-логика НЦИС-КВЭ: права доступа, жизненный цикл экспертного дела, аудит.

Все действия проходят через класс Service: он проверяет роль и принадлежность к организации,
меняет данные и записывает событие в неизменяемый журнал аудита.
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import uuid
from datetime import date, datetime
from functools import wraps

import db

ROLES = {
    "sysadmin": "Системный администратор оператора",
    "org_admin": "Администратор экспертной организации",
    "lead": "Руководитель экспертной группы",
    "expert": "Эксперт по разделу",
    "signer": "Подписант (руководитель организации)",
    "customer": "Заказчик / проектировщик",
    "auditor": "Аудитор / контролёр",
}
ORG_ROLES = ("org_admin", "lead", "expert", "signer")
PRIVILEGED = ("sysadmin", "org_admin", "signer")          # вход с двухфакторной аутентификацией

PROJECT_STATUSES = {
    "draft": "Черновик", "returned": "Возвращён на доукомплектование", "submitted": "Подан",
    "accepted": "Принят в работу", "in_review": "На экспертизе", "conclusion": "Заключение на подписании",
    "signed": "Заключение подписано",
}
REMARK_STATUSES = ("подготовлено", "направлено", "ответ получен", "принято", "не принято", "закрыто")
STAGES = ("ПСД", "ТЭО", "Эскизный проект")
KINDS = ("Комплексная вневедомственная экспертиза", "Экспертиза отдельного раздела")
SECTION_NAMES = ("Архитектурные решения", "Конструктивные решения", "Инженерные сети", "Сметная документация", "Пожарная безопасность")
DOC_TYPES = ("Пояснительная записка", "Проектная документация", "Смета", "Генеральный план", "Прочее")
REQUIRED_DOCS = ("Пояснительная записка", "Проектная документация", "Смета")
CLASSIFICATIONS = ("общедоступные", "внутренние", "конфиденциальные", "персональные")
CATEGORIES = ("критическое", "существенное", "рекомендация")
ALLOWED_EXT = ("pdf", "docx", "xlsx", "dwg", "zip", "png", "jpg", "txt")
MAX_FILE = 20 * 1024 * 1024
EICAR = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


class AppError(Exception):
    """Ошибка проверки данных или состояния — показывается пользователю."""


class Denied(AppError):
    """Недостаточно прав."""


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def today():
    return date.today().isoformat()


def check_date(value, what, not_past=True):
    try:
        d = date.fromisoformat(value or "")
    except ValueError:
        raise AppError(f"{what}: укажите дату в формате ГГГГ-ММ-ДД.")
    if not_past and d < date.today():
        raise AppError(f"{what} не может быть в прошлом.")
    return value


def required(**fields):
    empty = [name for name, value in fields.items() if not str(value or "").strip()]
    if empty:
        raise AppError("Не заполнены обязательные поля: " + ", ".join(empty) + ".")


class PortalEmulator:
    """Тестовый эмулятор государственного Портала.

    Официальные API и форматы Портала к ТЗ не приложены, поэтому настоящая интеграция не выполняется.
    Эмулятор нужен, чтобы проверить очередь отправки, квитанции, ошибки и повторную отправку.
    """

    def __init__(self):
        self.fail = False

    def send(self, correlation_id, payload):
        if self.fail:
            raise ConnectionError("Тестовый Портал недоступен (имитация сбоя)")
        return f"КВИТАНЦИЯ-ТЕСТ-{correlation_id[:8].upper()}"


def locked(fn):
    @wraps(fn)
    def wrapper(self, *a, **kw):
        with self.lock:
            try:
                result = fn(self, *a, **kw)
                self.con.commit()
                return result
            except Exception:
                self.con.rollback()
                raise
    return wrapper


class Service:
    def __init__(self, db_path, files_dir):
        self.db_path, self.files_dir = db_path, files_dir
        os.makedirs(files_dir, exist_ok=True)
        self.con = db.init(db_path)
        self.con.close()
        self.con = db.sqlite3.connect(db_path, check_same_thread=False, timeout=10)
        self.con.row_factory = db.sqlite3.Row
        self.con.execute("PRAGMA foreign_keys = ON")
        self.lock = threading.RLock()
        self.portal = PortalEmulator()

    # ------------------------------------------------------------------ служебное
    def one(self, sql, *args):
        return self.con.execute(sql, args).fetchone()

    def all(self, sql, *args):
        return self.con.execute(sql, args).fetchall()

    def run(self, sql, *args):
        return self.con.execute(sql, args).lastrowid

    def log(self, user, action, obj, details=""):
        """Запись в журнал аудита; каждая запись связана хешем с предыдущей."""
        last = self.one("SELECT hash FROM audit ORDER BY id DESC LIMIT 1")
        prev = last["hash"] if last else "0" * 64
        at = now()
        uid = user["id"] if user else None
        org = user["org_id"] if user else None
        h = hashlib.sha256(f"{prev}|{at}|{uid}|{org}|{action}|{obj}|{details}".encode()).hexdigest()
        self.run("INSERT INTO audit(at,user_id,org_id,action,object,details,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)",
                 at, uid, org, action, obj, details, prev, h)

    def notify(self, user_ids, text, project_id=None):
        for uid in set(user_ids):
            if uid:
                self.run("INSERT INTO notifications(user_id,at,text,project_id) VALUES(?,?,?,?)", uid, now(), text, project_id)

    def org_users(self, org_id, *roles):
        marks = ",".join("?" * len(roles))
        return self.all(f"SELECT * FROM users WHERE org_id=? AND active=1 AND role IN ({marks}) ORDER BY name", org_id, *roles)

    def user(self, user_id):
        return self.one("SELECT * FROM users WHERE id=?", user_id)

    def need_role(self, user, *roles):
        if user["role"] not in roles:
            raise Denied("Для этого действия нужна роль: " + ", ".join(ROLES[r] for r in roles) + ".")

    # ------------------------------------------------------------------ учётные записи
    @locked
    def authenticate(self, login, password):
        u = self.one("SELECT * FROM users WHERE login=?", (login or "").strip())
        if u and u["active"] and db.check_password(password or "", u["pw_hash"]):
            self.log(u, "вход: пароль принят", f"user:{u['id']}")
            return u
        self.log(None, "неудачный вход", f"login:{(login or '')[:40]}")
        return None

    @locked
    def create_user(self, actor, org_id, login, name, role, password, conflicts="", attest_sections="", attest_until=""):
        if actor is not None:
            self.need_role(actor, "sysadmin", "org_admin")
            if actor["role"] == "org_admin":
                if org_id != actor["org_id"] or role not in ORG_ROLES:
                    raise Denied("Администратор организации создаёт только сотрудников своей организации.")
        required(Логин=login, ФИО=name, Пароль=password)
        if role not in ROLES:
            raise AppError("Неизвестная роль.")
        if role in ORG_ROLES and not org_id:
            raise AppError("Для этой роли нужно выбрать организацию.")
        if len(password) < 8:
            raise AppError("Пароль должен быть не короче 8 символов.")
        if self.one("SELECT 1 FROM users WHERE login=?", login):
            raise AppError("Такой логин уже есть.")
        uid = self.run("INSERT INTO users(org_id,login,name,role,pw_hash,conflicts,attest_sections,attest_until,sig_key) VALUES(?,?,?,?,?,?,?,?,?)",
                       org_id if role in ORG_ROLES else None, login.strip(), name.strip(), role, db.hash_password(password),
                       conflicts, attest_sections, attest_until, secrets.token_hex(32))
        self.log(actor, "создана учётная запись", f"user:{uid}", f"{login}, {role}")
        return uid

    @locked
    def set_active(self, actor, user_id, active):
        self.need_role(actor, "sysadmin", "org_admin")
        target = self.user(user_id)
        if not target or (actor["role"] == "org_admin" and target["org_id"] != actor["org_id"]):
            raise Denied("Нет доступа к этой учётной записи.")
        if target["id"] == actor["id"]:
            raise AppError("Нельзя заблокировать самого себя.")
        self.run("UPDATE users SET active=? WHERE id=?", 1 if active else 0, user_id)
        self.log(actor, "разблокирована учётная запись" if active else "заблокирована учётная запись", f"user:{user_id}")

    # ------------------------------------------------------------------ доступ к проектам
    def _project(self, pid):
        p = self.one("SELECT * FROM projects WHERE id=?", pid)
        if not p:
            raise Denied("Проект не найден или нет доступа.")
        return p

    def can_content(self, user, p):
        """Доступ к экспертным материалам (документы, замечания, заключения)."""
        role = user["role"]
        if role == "customer":
            return p["customer_id"] == user["id"]
        if role not in ORG_ROLES or user["org_id"] != p["org_id"] or p["status"] in ("draft", "returned"):
            return False
        if role in ("org_admin", "signer"):
            return True
        if role == "lead":
            return p["lead_id"] == user["id"]
        return bool(self.one("SELECT 1 FROM sections WHERE project_id=? AND expert_id=?", p["id"], user["id"]))

    def can_meta(self, user, p):
        """Доступ к карточке (реквизиты и статус) без содержимого."""
        return user["role"] in ("sysadmin", "auditor") or self.can_content(user, p)

    @locked
    def project(self, user, pid, content=False):
        p = self._project(pid)
        if not (self.can_content(user, p) if content else self.can_meta(user, p)):
            self.log(user, "отказано в доступе", f"project:{pid}")
            self.con.commit()
            raise Denied("Проект не найден или нет доступа.")
        return p

    @locked
    def projects(self, user):
        return [p for p in self.all("SELECT * FROM projects ORDER BY id DESC") if self.can_meta(user, p)]

    # ------------------------------------------------------------------ регистрация и приём (5.1)
    @locked
    def create_project(self, user, name, customer_name, designer, location, stage, kind, org_id):
        self.need_role(user, "customer")
        required(Объект=name, Заказчик=customer_name, Проектировщик=designer, Местоположение=location)
        if stage not in STAGES or kind not in KINDS:
            raise AppError("Выберите стадию и вид экспертизы из списка.")
        if not self.one("SELECT 1 FROM orgs WHERE id=?", org_id):
            raise AppError("Выберите экспертную организацию.")
        pid = self.run("INSERT INTO projects(name,customer_id,customer_name,designer,location,stage,kind,org_id,status,created_at) "
                       "VALUES(?,?,?,?,?,?,?,?,'draft',?)",
                       name.strip(), user["id"], customer_name.strip(), designer.strip(), location.strip(), stage, kind, org_id, now())
        code = f"КВЭ-{date.today().year}-{pid:04d}"
        self.run("UPDATE projects SET code=? WHERE id=?", code, pid)
        self.log(user, "зарегистрирована карточка проекта", f"project:{pid}", code)
        return pid

    def latest_docs(self, pid):
        return self.all("SELECT * FROM documents d WHERE project_id=? AND version=(SELECT MAX(version) FROM documents x "
                        "WHERE x.project_id=d.project_id AND x.doc_type=d.doc_type) ORDER BY doc_type", pid)

    @locked
    def upload(self, user, pid, doc_type, filename, data, classification):
        p = self._project(pid)
        if user["role"] != "customer" or p["customer_id"] != user["id"]:
            raise Denied("Загружать материалы может только заказчик (проектировщик) этого проекта.")
        if p["status"] in ("conclusion", "signed"):
            raise AppError("На этой стадии загрузка новых версий закрыта.")
        if doc_type not in DOC_TYPES or classification not in CLASSIFICATIONS:
            raise AppError("Выберите тип документа и категорию данных.")
        filename = os.path.basename((filename or "").replace("\\", "/")).strip()
        ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
        if ext not in ALLOWED_EXT:
            raise AppError("Недопустимый формат файла. Разрешены: " + ", ".join(ALLOWED_EXT) + ".")
        if not data:
            raise AppError("Файл пустой.")
        if len(data) > MAX_FILE:
            raise AppError(f"Файл больше {MAX_FILE // 1024 // 1024} МБ.")
        if EICAR in data:
            self.log(user, "файл отклонён проверкой безопасности", f"project:{pid}", filename)
            self.con.commit()
            raise AppError("Файл не прошёл проверку безопасности (обнаружена тестовая сигнатура EICAR).")
        sha = hashlib.sha256(data).hexdigest()
        prev = self.one("SELECT * FROM documents WHERE project_id=? AND doc_type=? ORDER BY version DESC LIMIT 1", pid, doc_type)
        if prev and prev["sha256"] == sha:
            raise AppError("Этот файл уже загружен как текущая версия.")
        path = os.path.join(self.files_dir, sha)
        if not os.path.exists(path):                      # оригинал хранится как есть и не перезаписывается
            with open(path, "wb") as f:
                f.write(data)
        did = self.run("INSERT INTO documents(project_id,doc_type,filename,version,size,ext,sha256,author_id,uploaded_at,classification,prev_id) "
                       "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       pid, doc_type, filename, (prev["version"] + 1) if prev else 1, len(data), ext, sha, user["id"], now(),
                       classification, prev["id"] if prev else None)
        self.log(user, "загружен документ", f"document:{did}", f"{doc_type} v{(prev['version'] + 1) if prev else 1}, sha256 {sha[:12]}…")
        if p["status"] in ("accepted", "in_review"):
            experts = [r["expert_id"] for r in self.all("SELECT expert_id FROM sections WHERE project_id=?", pid)]
            self.notify(experts + [p["lead_id"]], f"{p['code']}: загружена новая версия документа «{doc_type}»", pid)
        return did

    @locked
    def read_document(self, user, doc_id):
        d = self.one("SELECT * FROM documents WHERE id=?", doc_id)
        if not d or not self.can_content(user, self._project(d["project_id"])):
            raise Denied("Документ не найден или нет доступа.")
        with open(os.path.join(self.files_dir, d["sha256"]), "rb") as f:
            data = f.read()
        if hashlib.sha256(data).hexdigest() != d["sha256"]:
            raise AppError("Контрольная сумма не совпадает: файл повреждён.")
        self.log(user, "просмотр (скачивание) документа", f"document:{doc_id}")
        return d, data

    @locked
    def submit(self, user, pid):
        p = self._project(pid)
        if user["role"] != "customer" or p["customer_id"] != user["id"]:
            raise Denied("Подать проект может только его заказчик.")
        if p["status"] not in ("draft", "returned"):
            raise AppError("Проект уже подан.")
        have = {d["doc_type"] for d in self.latest_docs(pid)}
        missing = [t for t in REQUIRED_DOCS if t not in have]
        package = "; ".join(f"{d['doc_type']} v{d['version']}" for d in self.latest_docs(pid)) or "файлов нет"
        if missing:
            note = f"{now()}: пакет неполный. Не хватает: {', '.join(missing)}. Состав: {package}."
            self.run("UPDATE projects SET status='returned', submitted_at=?, check_note=? WHERE id=?", now(), note, pid)
            self.notify([user["id"]], f"{p['code']}: возвращён на доукомплектование ({', '.join(missing)})", pid)
            self.log(user, "проверка комплектности: возврат", f"project:{pid}", ", ".join(missing))
            return False
        note = f"{now()}: пакет комплектен. Состав: {package}."
        self.run("UPDATE projects SET status='submitted', submitted_at=?, check_note=? WHERE id=?", now(), note, pid)
        self.notify([u["id"] for u in self.org_users(p["org_id"], "org_admin")], f"{p['code']}: подан новый проект", pid)
        self.notify([user["id"]], f"{p['code']}: проект принят системой", pid)
        self.log(user, "проект подан", f"project:{pid}", note)
        return True

    # ------------------------------------------------------------------ управление делом (5.2)
    def conflict(self, person, p):
        names = [c.strip().lower() for c in person["conflicts"].split(";") if c.strip()]
        for company in (p["customer_name"], p["designer"]):
            if company.strip().lower() in names:
                return company
        return None

    @locked
    def accept(self, user, pid, lead_id, deadline):
        self.need_role(user, "org_admin")
        p = self._project(pid)
        if user["org_id"] != p["org_id"]:
            raise Denied("Проект другой организации.")
        if p["status"] != "submitted":
            raise AppError("Принять можно только поданный проект.")
        lead = self.user(lead_id)
        if not lead or lead["org_id"] != p["org_id"] or lead["role"] != "lead" or not lead["active"]:
            raise AppError("Выберите руководителя экспертной группы своей организации.")
        company = self.conflict(lead, p)
        if company:
            self.log(user, "назначение запрещено: конфликт интересов", f"project:{pid}", f"{lead['name']} — {company}")
            self.con.commit()
            raise AppError(f"Конфликт интересов: {lead['name']} связан с «{company}». Назначение запрещено.")
        check_date(deadline, "Срок экспертизы")
        self.run("UPDATE projects SET status='accepted', lead_id=?, deadline=? WHERE id=?", lead_id, deadline, pid)
        self.run("INSERT INTO assignment_history(project_id,at,by_id,text) VALUES(?,?,?,?)", pid, now(), user["id"],
                 f"Руководитель группы: {lead['name']}, срок {deadline}")
        self.notify([lead_id], f"{p['code']}: вы назначены руководителем экспертной группы", pid)
        self.notify([p["customer_id"]], f"{p['code']}: проект принят в работу", pid)
        self.log(user, "проект принят, назначен руководитель", f"project:{pid}", lead["name"])

    @locked
    def assign_section(self, user, pid, name, expert_id, basis, due):
        self.need_role(user, "lead")
        p = self._project(pid)
        if p["lead_id"] != user["id"]:
            raise Denied("Вы не руководитель этой группы.")
        if p["status"] not in ("accepted", "in_review"):
            raise AppError("Назначать экспертов можно только в проекте, принятом в работу.")
        if name not in SECTION_NAMES:
            raise AppError("Выберите раздел из списка.")
        required(Основание=basis)
        check_date(due, "Срок по разделу")
        expert = self.user(expert_id)
        if not expert or expert["org_id"] != p["org_id"] or expert["role"] != "expert" or not expert["active"]:
            raise AppError("Выберите эксперта своей организации.")
        company = self.conflict(expert, p)
        if company:
            self.log(user, "назначение запрещено: конфликт интересов", f"project:{pid}", f"{expert['name']} — {company}")
            self.con.commit()
            raise AppError(f"Конфликт интересов: {expert['name']} связан с «{company}». Назначение запрещено.")
        if name not in expert["attest_sections"].split(";") or expert["attest_until"] < today():
            self.log(user, "назначение запрещено: нет действующего аттестата", f"project:{pid}", expert["name"])
            self.con.commit()
            raise AppError(f"У эксперта {expert['name']} нет действующего аттестата по разделу «{name}».")
        old = self.one("SELECT * FROM sections WHERE project_id=? AND name=?", pid, name)
        if old:
            if old["status"] == "closed":
                raise AppError("Раздел уже закрыт.")
            self.run("UPDATE sections SET expert_id=?, basis=?, due=? WHERE id=?", expert_id, basis.strip(), due, old["id"])
            text = f"Замена эксперта по разделу «{name}»: {self.user(old['expert_id'])['name']} → {expert['name']}. Основание: {basis}"
        else:
            self.run("INSERT INTO sections(project_id,name,expert_id,basis,due) VALUES(?,?,?,?,?)", pid, name, expert_id, basis.strip(), due)
            text = f"Раздел «{name}»: эксперт {expert['name']}, срок {due}. Основание: {basis}"
        self.run("INSERT INTO assignment_history(project_id,at,by_id,text) VALUES(?,?,?,?)", pid, now(), user["id"], text)
        self.run("UPDATE projects SET status='in_review' WHERE id=?", pid)
        self.notify([expert_id], f"{p['code']}: вам назначен раздел «{name}»", pid)
        self.log(user, "назначен эксперт по разделу", f"project:{pid}", text)

    # ------------------------------------------------------------------ замечания (5.3)
    def _remark(self, rid):
        r = self.one("SELECT * FROM remarks WHERE id=?", rid)
        if not r:
            raise Denied("Замечание не найдено.")
        return r, self._project(r["project_id"]), self.one("SELECT * FROM sections WHERE id=?", r["section_id"])

    def _is_latest(self, doc):
        top = self.one("SELECT MAX(version) v FROM documents WHERE project_id=? AND doc_type=?", doc["project_id"], doc["doc_type"])
        return top["v"] == doc["version"]

    def _event(self, user, rid, action, text="", doc_id=None):
        self.run("INSERT INTO remark_events(remark_id,at,user_id,action,text,doc_id) VALUES(?,?,?,?,?,?)", rid, now(), user["id"], action, text, doc_id)
        self.log(user, f"замечание: {action}", f"remark:{rid}")

    @locked
    def create_remark(self, user, section_id, doc_id, sheet, text, basis, category, due):
        self.need_role(user, "expert")
        s = self.one("SELECT * FROM sections WHERE id=?", section_id)
        if not s or s["expert_id"] != user["id"]:
            raise Denied("Замечания можно писать только по своему разделу.")
        if s["status"] == "closed":
            raise AppError("Раздел закрыт.")
        doc = self.one("SELECT * FROM documents WHERE id=?", doc_id)
        if not doc or doc["project_id"] != s["project_id"]:
            raise AppError("Выберите документ этого проекта.")
        if not self._is_latest(doc):
            raise AppError("Рассматривается только актуальная версия документа.")
        required(Суть_замечания=text, Нормативное_основание=basis)
        if category not in CATEGORIES:
            raise AppError("Выберите категорию.")
        check_date(due, "Срок ответа")
        rid = self.run("INSERT INTO remarks(project_id,section_id,doc_id,sheet,text,basis,category,due,status,created_by,created_at) "
                       "VALUES(?,?,?,?,?,?,?,?,'подготовлено',?,?)",
                       s["project_id"], section_id, doc_id, (sheet or "").strip(), text.strip(), basis.strip(), category, due, user["id"], now())
        self._event(user, rid, "подготовлено", text.strip(), doc_id)
        return rid

    def _expert_remark(self, user, rid, *statuses):
        self.need_role(user, "expert")
        r, p, s = self._remark(rid)
        if s["expert_id"] != user["id"]:
            raise Denied("Это замечание другого раздела.")
        if r["status"] not in statuses:
            raise AppError(f"Действие невозможно в статусе «{r['status']}».")
        return r, p, s

    @locked
    def send_remark(self, user, rid):
        r, p, s = self._expert_remark(user, rid, "подготовлено")
        self.run("UPDATE remarks SET status='направлено' WHERE id=?", rid)
        self._event(user, rid, "направлено")
        self.notify([p["customer_id"]], f"{p['code']}: получено замечание по разделу «{s['name']}», срок ответа {r['due']}", p["id"])

    @locked
    def answer_remark(self, user, rid, text, doc_id=None):
        r, p, s = self._remark(rid)
        if user["role"] != "customer" or p["customer_id"] != user["id"]:
            raise Denied("Отвечать на замечание может только заказчик проекта.")
        if r["status"] not in ("направлено", "не принято"):
            raise AppError(f"Сейчас ответ не требуется (статус «{r['status']}»).")
        required(Ответ=text)
        if doc_id:
            doc = self.one("SELECT * FROM documents WHERE id=?", doc_id)
            if not doc or doc["project_id"] != p["id"] or not self._is_latest(doc):
                raise AppError("К ответу можно приложить только актуальную версию документа проекта.")
        self.run("UPDATE remarks SET status='ответ получен' WHERE id=?", rid)
        self._event(user, rid, "ответ получен", text.strip(), doc_id)
        self.notify([s["expert_id"]], f"{p['code']}: получен ответ на замечание №{rid}", p["id"])

    @locked
    def decide_remark(self, user, rid, accepted, text=""):
        r, p, s = self._expert_remark(user, rid, "ответ получен")
        if not accepted:
            required(Причина_отклонения=text)
        status = "принято" if accepted else "не принято"
        self.run("UPDATE remarks SET status=? WHERE id=?", status, rid)
        self._event(user, rid, status, (text or "").strip())
        self.notify([p["customer_id"]], f"{p['code']}: ответ по замечанию №{rid} — {status}", p["id"])

    @locked
    def close_remark(self, user, rid):
        self._expert_remark(user, rid, "принято")
        self.run("UPDATE remarks SET status='закрыто' WHERE id=?", rid)
        self._event(user, rid, "закрыто")

    @locked
    def close_section(self, user, section_id, result):
        self.need_role(user, "expert")
        s = self.one("SELECT * FROM sections WHERE id=?", section_id)
        if not s or s["expert_id"] != user["id"]:
            raise Denied("Это не ваш раздел.")
        if s["status"] == "closed":
            raise AppError("Раздел уже закрыт.")
        required(Экспертный_результат=result)
        left = self.one("SELECT COUNT(*) n FROM remarks WHERE section_id=? AND status<>'закрыто'", section_id)["n"]
        if left:
            raise AppError(f"Сначала закройте все замечания раздела (не закрыто: {left}).")
        p = self._project(s["project_id"])
        self.run("UPDATE sections SET status='closed', result=? WHERE id=?", result.strip(), section_id)
        self.notify([p["lead_id"]], f"{p['code']}: раздел «{s['name']}» закрыт", p["id"])
        self.log(user, "раздел закрыт", f"section:{section_id}", result.strip())

    # ------------------------------------------------------------------ заключение и подпись (5.4)
    def _sections_ready(self, pid):
        sections = self.all("SELECT s.*, u.name expert FROM sections s JOIN users u ON u.id=s.expert_id WHERE project_id=? ORDER BY s.id", pid)
        if not sections:
            raise AppError("В деле нет экспертных разделов.")
        open_ = [s["name"] for s in sections if s["status"] != "closed"]
        if open_:
            raise AppError("Не закрыты разделы: " + ", ".join(open_) + ".")
        return sections

    @locked
    def form_conclusion(self, user, pid):
        self.need_role(user, "lead")
        p = self._project(pid)
        if p["lead_id"] != user["id"]:
            raise Denied("Вы не руководитель этой группы.")
        if p["status"] not in ("in_review", "conclusion", "signed"):
            raise AppError("Заключение формируется после экспертизы разделов.")
        sections = self._sections_ready(pid)
        org = self.one("SELECT * FROM orgs WHERE id=?", p["org_id"])
        version = (self.one("SELECT MAX(version) v FROM conclusions WHERE project_id=?", pid)["v"] or 0) + 1
        lines = [f"СВОДНОЕ ЗАКЛЮЧЕНИЕ (тестовое) № {p['code']}, версия {version}",
                 f"Экспертная организация: {org['name']}, БИН {org['bin']}",
                 f"Объект: {p['name']}", f"Местоположение: {p['location']}",
                 f"Заказчик: {p['customer_name']}. Проектировщик: {p['designer']}",
                 f"Стадия: {p['stage']}. Вид: {p['kind']}", "Результаты по разделам:"]
        lines += [f"  {i}. {s['name']} (эксперт {s['expert']}): {s['result']}" for i, s in enumerate(sections, 1)]
        lines += ["Документы пакета:"] + [f"  • {d['doc_type']} v{d['version']}, SHA-256 {d['sha256']}" for d in self.latest_docs(pid)]
        lines.append(f"Сформировал: {user['name']}, {now()}")
        text = "\n".join(lines)
        cid = self.run("INSERT INTO conclusions(project_id,version,text,sha256,created_by,created_at) VALUES(?,?,?,?,?,?)",
                       pid, version, text, hashlib.sha256(text.encode()).hexdigest(), user["id"], now())
        self.run("UPDATE projects SET status='conclusion' WHERE id=?", pid)
        self.notify([u["id"] for u in self.org_users(p["org_id"], "signer")], f"{p['code']}: заключение v{version} ожидает подписи", pid)
        self.log(user, "сформировано заключение", f"conclusion:{cid}", f"версия {version}")
        return cid

    def _signature(self, signer, sha):
        return hmac.new(bytes.fromhex(signer["sig_key"]), sha.encode(), hashlib.sha256).hexdigest()

    @locked
    def sign(self, user, cid):
        self.need_role(user, "signer")
        c = self.one("SELECT * FROM conclusions WHERE id=?", cid)
        if not c:
            raise Denied("Заключение не найдено.")
        p = self._project(c["project_id"])
        if user["org_id"] != p["org_id"]:
            raise Denied("Подписать может только руководитель той же организации.")
        if c["signature"]:
            raise AppError("Эта версия уже подписана.")
        if c["version"] != self.one("SELECT MAX(version) v FROM conclusions WHERE project_id=?", p["id"])["v"]:
            raise AppError("Подписывается только последняя версия заключения.")
        if hashlib.sha256(c["text"].encode()).hexdigest() != c["sha256"]:
            raise AppError("Нарушена целостность заключения.")
        self._sections_ready(p["id"])
        meta = json.dumps({"подписант": user["name"], "роль": ROLES[user["role"]], "время": now(),
                           "алгоритм": "HMAC-SHA256 (учебная имитация ЭЦП, не имеет юридической силы)"}, ensure_ascii=False)
        self.run("UPDATE conclusions SET signed_by=?, signed_at=?, signature=?, sig_meta=? WHERE id=?",
                 user["id"], now(), self._signature(user, c["sha256"]), meta, cid)
        self.run("UPDATE projects SET status='signed' WHERE id=?", p["id"])
        self._enqueue(p, "результат экспертизы", {"код": p["code"], "версия": c["version"], "sha256": c["sha256"]})
        self.notify([p["customer_id"], p["lead_id"]], f"{p['code']}: заключение v{c['version']} подписано", p["id"])
        self.log(user, "подписано заключение", f"conclusion:{cid}")

    def verify_conclusion(self, c):
        """Проверка целостности: текст не менялся и подпись соответствует ключу подписанта."""
        if hashlib.sha256(c["text"].encode()).hexdigest() != c["sha256"]:
            return False
        if not c["signature"]:
            return True
        return hmac.compare_digest(c["signature"], self._signature(self.user(c["signed_by"]), c["sha256"]))

    # ------------------------------------------------------------------ Портал (5.5)
    def _enqueue(self, p, kind, payload):
        cid = str(uuid.uuid4())
        self.run("INSERT INTO outbox(project_id,correlation_id,kind,payload,status,created_at) VALUES(?,?,?,?,'в очереди',?)",
                 p["id"], cid, kind, json.dumps(payload, ensure_ascii=False), now())

    @locked
    def process_outbox(self, user):
        self.need_role(user, "sysadmin")
        sent = failed = 0
        for m in self.all("SELECT * FROM outbox WHERE status<>'доставлено' ORDER BY id"):
            started = now()
            try:
                receipt = self.portal.send(m["correlation_id"], m["payload"])
                self.run("UPDATE outbox SET status='доставлено', attempts=attempts+1, sent_at=?, answered_at=?, response=?, error='' WHERE id=?",
                         started, now(), receipt, m["id"])
                self.log(user, "сообщение доставлено на тестовый Портал", f"outbox:{m['id']}", receipt)
                sent += 1
            except ConnectionError as e:
                self.run("UPDATE outbox SET status='ошибка', attempts=attempts+1, sent_at=?, answered_at=?, error=? WHERE id=?",
                         started, now(), str(e), m["id"])
                self.log(user, "ошибка отправки на тестовый Портал", f"outbox:{m['id']}", str(e))
                failed += 1
        return sent, failed

    @locked
    def outbox(self, user):
        self.need_role(user, "sysadmin", "auditor")
        return self.all("SELECT o.*, p.code FROM outbox o JOIN projects p ON p.id=o.project_id ORDER BY o.id DESC")

    # ------------------------------------------------------------------ отчётность и аудит (5.6)
    @locked
    def report(self, user):
        self.need_role(user, "sysadmin", "auditor", "org_admin", "lead")
        scope = "" if user["role"] in ("sysadmin", "auditor") else f" AND p.org_id={int(user['org_id'])}"
        data = {
            "statuses": self.all(f"SELECT status, COUNT(*) n FROM projects p WHERE 1=1{scope} GROUP BY status"),
            "orgs": self.all(f"SELECT o.name, COUNT(p.id) total, SUM(p.status='signed') signed, "
                             f"SUM(p.status IN ('accepted','in_review','conclusion')) active FROM orgs o LEFT JOIN projects p ON p.org_id=o.id "
                             f"WHERE 1=1{scope.replace('p.org_id', 'o.id')} GROUP BY o.id ORDER BY o.name"),
            "overdue": self.all(f"SELECT p.code, s.name, s.due, u.name expert FROM sections s JOIN projects p ON p.id=s.project_id "
                                f"JOIN users u ON u.id=s.expert_id WHERE s.status='open' AND s.due<?{scope}", today()),
            "deadlines": self.all(f"SELECT p.code, p.deadline, p.status FROM projects p WHERE p.deadline IS NOT NULL AND p.status<>'signed'{scope} ORDER BY p.deadline"),
            "load": [], "failures": [],
        }
        if user["role"] != "auditor":                      # нагрузка по фамилиям не нужна аудитору
            data["load"] = self.all(f"SELECT u.name, COUNT(s.id) sections, SUM(s.status='open') open FROM sections s "
                                    f"JOIN projects p ON p.id=s.project_id JOIN users u ON u.id=s.expert_id WHERE 1=1{scope} GROUP BY u.id ORDER BY open DESC")
        if user["role"] == "sysadmin":
            data["load"] = []                              # оператор видит только агрегированные цифры
        if user["role"] in ("sysadmin", "auditor"):
            data["overdue"] = []
            data["failures"] = self.all("SELECT correlation_id, attempts, error, answered_at FROM outbox WHERE status='ошибка'")
        return data

    @locked
    def audit_rows(self, user, limit=200):
        self.need_role(user, "sysadmin", "auditor", "org_admin")
        sql = "SELECT a.*, u.name user_name FROM audit a LEFT JOIN users u ON u.id=a.user_id"
        if user["role"] == "org_admin":
            return self.all(sql + " WHERE a.org_id=? ORDER BY a.id DESC LIMIT ?", user["org_id"], limit)
        return self.all(sql + " ORDER BY a.id DESC LIMIT ?", limit)

    @locked
    def verify_audit(self):
        prev = "0" * 64
        for a in self.all("SELECT * FROM audit ORDER BY id"):
            expect = hashlib.sha256(f"{prev}|{a['at']}|{a['user_id']}|{a['org_id']}|{a['action']}|{a['object']}|{a['details']}".encode()).hexdigest()
            if a["prev_hash"] != prev or a["hash"] != expect:
                return False
            prev = a["hash"]
        return True
