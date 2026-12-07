"""HTML-страницы интерфейса. Все пользовательские данные экранируются функцией e()."""
import json
from datetime import date, timedelta
from html import escape

import services as sv


def e(value):
    return escape("" if value is None else str(value), quote=True)


STATUS_CLASS = {"ok": "ok", "bad": "bad", "signed": "ok", "returned": "bad", "submitted": "warn", "conclusion": "warn",
                "закрыто": "ok", "принято": "ok", "не принято": "bad", "направлено": "warn", "ответ получен": "info",
                "доставлено": "ok", "ошибка": "bad", "в очереди": "warn", "closed": "ok", "open": "info"}


def badge(key, text=None):
    return f'<span class="badge {STATUS_CLASS.get(key, "")}">{e(text or key)}</span>'


def options(items, selected=None):
    return "".join(f'<option value="{e(v)}"{" selected" if str(v) == str(selected) else ""}>{e(t)}</option>' for v, t in items)


def simple_options(values, selected=None):
    return options([(v, v) for v in values], selected)


def table(head, rows, empty="Нет данных"):
    if not rows:
        return f'<p class="muted">{e(empty)}</p>'
    h = "".join(f"<th>{e(c)}</th>" for c in head)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table></div>'


def form(action, csrf, inner, button, cls="", multipart=False):
    enc = ' enctype="multipart/form-data"' if multipart else ""
    return (f'<form method="post" action="{e(action)}" class="{cls}"{enc}><input type="hidden" name="csrf" value="{csrf}">'
            f'{inner}<button type="submit">{e(button)}</button></form>')


def field(label, name, value="", kind="text", required=True):
    req = " required" if required else ""
    return f'<label>{e(label)}<input type="{kind}" name="{name}" value="{e(value)}"{req}></label>'


def select(label, name, opts):
    return f'<label>{e(label)}<select name="{name}">{opts}</select></label>'


def area(label, name, required=True):
    return f'<label class="wide">{e(label)}<textarea name="{name}" rows="2"{" required" if required else ""}></textarea></label>'


def soon(days=14):
    return (date.today() + timedelta(days=days)).isoformat()


def layout(title, user, body, flash=None, csrf=""):
    nav = ""
    if user:
        links = [("/", "Проекты")]
        if user["role"] == "customer":
            links.append(("/projects/new", "Подать проект"))
        if user["role"] in ("sysadmin", "org_admin"):
            links.append(("/users", "Пользователи"))
        if user["role"] in ("sysadmin", "auditor", "org_admin", "lead"):
            links.append(("/reports", "Отчёты"))
        if user["role"] in ("sysadmin", "auditor", "org_admin"):
            links.append(("/audit", "Журнал аудита"))
        if user["role"] in ("sysadmin", "auditor"):
            links.append(("/portal", "Обмен с Порталом"))
        items = "".join(f'<a href="{h}">{t}</a>' for h, t in links)
        nav = (f'<nav>{items}<span class="who">{e(user["name"])} · {e(sv.ROLES[user["role"]])}</span>'
               f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf}"><button class="link">Выйти</button></form></nav>')
    note = ""
    if flash:
        kind, text = flash
        note = f'<div class="flash {kind}">{e(text)}</div>'
    return (f'<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{e(title)} — НЦИС-КВЭ</title><link rel="stylesheet" href="/static/style.css"></head><body>'
            f'<header><div class="brand"><b>НЦИС-КВЭ</b><span>прототип информационной системы вневедомственной экспертизы</span></div>{nav}</header>'
            f'<main>{note}{body}</main>'
            f'<footer>Учебный прототип по ТЗ-ИС-01. Подпись и обмен с Порталом являются имитацией и не имеют юридической силы.</footer></body></html>')


def login_page(flash=None):
    body = ('<section class="card narrow"><h1>Вход в систему</h1><form method="post" action="/login">'
            + field("Логин", "login") + field("Пароль", "password", kind="password")
            + '<button type="submit">Войти</button></form>'
              '<p class="muted">Демо-учётные записи перечислены в README. Для привилегированных ролей нужен второй фактор.</p></section>')
    return layout("Вход", None, body, flash)


def mfa_page(flash=None):
    body = ('<section class="card narrow"><h1>Второй фактор</h1><p>Одноразовый код выведен в терминале, где запущен сервер.</p>'
            '<form method="post" action="/mfa">' + field("Код из 6 цифр", "code") + '<button type="submit">Подтвердить</button></form></section>')
    return layout("Подтверждение входа", None, body, flash)


def dashboard(svc, user):
    orgs = {o["id"]: o["name"] for o in svc.all("SELECT * FROM orgs")}
    rows = []
    for p in svc.projects(user):
        rows.append([f'<a href="/project/{p["id"]}">{e(p["code"])}</a>', e(p["name"]), e(orgs.get(p["org_id"])),
                     e(p["customer_name"]), badge(p["status"], sv.PROJECT_STATUSES[p["status"]]), e(p["deadline"] or "—")])
    notes = svc.all("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 6", user["id"])
    note_html = "".join(f'<li><span class="muted">{e(n["at"][:16])}</span> {e(n["text"])}</li>' for n in notes) or '<li class="muted">Уведомлений нет</li>'
    return (f'<h1>Экспертные дела</h1><section class="card">{table(["Код", "Объект", "Экспертная организация", "Заказчик", "Статус", "Срок"], rows, "Доступных проектов нет")}</section>'
            f'<section class="card"><h2>Уведомления</h2><ul class="notes">{note_html}</ul></section>')


def new_project(svc, csrf):
    orgs = [(o["id"], o["name"]) for o in svc.all("SELECT * FROM orgs ORDER BY name")]
    inner = (field("Наименование объекта", "name") + field("Заказчик", "customer_name") + field("Проектировщик", "designer")
             + field("Местоположение", "location") + select("Стадия", "stage", simple_options(sv.STAGES))
             + select("Вид экспертизы", "kind", simple_options(sv.KINDS)) + select("Экспертная организация", "org_id", options(orgs)))
    return f'<h1>Регистрация проекта</h1><section class="card">{form("/projects/new", csrf, inner, "Создать карточку", "grid")}</section>'


def project_page(svc, user, p, csrf):
    content = svc.can_content(user, p)
    org = svc.one("SELECT * FROM orgs WHERE id=?", p["org_id"])
    lead = svc.user(p["lead_id"]) if p["lead_id"] else None
    info = [("Статус", badge(p["status"], sv.PROJECT_STATUSES[p["status"]])), ("Экспертная организация", e(org["name"])),
            ("Заказчик", e(p["customer_name"])), ("Проектировщик", e(p["designer"])), ("Местоположение", e(p["location"])),
            ("Стадия и вид", e(f'{p["stage"]}, {p["kind"]}')), ("Руководитель группы", e(lead["name"] if lead else "не назначен")),
            ("Подан", e(p["submitted_at"] or "—")), ("Срок экспертизы", e(p["deadline"] or "—")),
            ("Проверка комплектности", e(p["check_note"] or "—"))]
    out = [f'<h1>{e(p["code"])}. {e(p["name"])}</h1><section class="card"><dl>'
           + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in info) + "</dl></section>"]
    if not content:
        out.append('<p class="flash info">Для вашей роли доступны только реквизиты и статус. Экспертные материалы скрыты.</p>')
        return "".join(out)

    pid = p["id"]
    owner = user["role"] == "customer" and p["customer_id"] == user["id"]

    # документы
    all_docs = svc.all("SELECT d.*, u.name author FROM documents d JOIN users u ON u.id=d.author_id WHERE project_id=? ORDER BY doc_type, version DESC", pid)
    latest = {d["id"] for d in svc.latest_docs(pid)}
    rows = [[e(d["doc_type"]), f'<a href="/doc/{d["id"]}">{e(d["filename"])}</a>',
             f'v{d["version"]} {badge("ok" if d["id"] in latest else "", "актуальная") if d["id"] in latest else ""}',
             e(f'{d["size"]} байт'), e(d["author"]), e(d["uploaded_at"][:16]), e(d["classification"]),
             f'<code title="{e(d["sha256"])}">{e(d["sha256"][:12])}…</code>'] for d in all_docs]
    block = [f'<section class="card"><h2>Документы и версии</h2>{table(["Тип", "Файл", "Версия", "Размер", "Автор", "Загружен", "Категория", "SHA-256"], rows, "Файлы ещё не загружены")}']
    if owner and p["status"] not in ("conclusion", "signed"):
        inner = (select("Тип документа", "doc_type", simple_options(sv.DOC_TYPES))
                 + select("Категория данных", "classification", simple_options(sv.CLASSIFICATIONS, "конфиденциальные"))
                 + '<label>Файл<input type="file" name="file" required></label>')
        block.append("<h3>Загрузить файл или новую версию</h3>" + form(f"/project/{pid}/upload", csrf, inner, "Загрузить", "grid", True))
    if owner and p["status"] in ("draft", "returned"):
        block.append(form(f"/project/{pid}/submit", csrf, "", "Подать на экспертизу"))
    out.append("".join(block) + "</section>")

    if user["role"] == "org_admin" and p["status"] == "submitted":
        leads = [(u["id"], u["name"]) for u in svc.org_users(p["org_id"], "lead")]
        inner = select("Руководитель группы", "lead_id", options(leads)) + field("Срок экспертизы", "deadline", soon(30), "date")
        out.append(f'<section class="card"><h2>Принять проект в работу</h2>{form(f"/project/{pid}/accept", csrf, inner, "Принять и назначить", "grid")}</section>')

    # разделы и назначения
    sections = svc.all("SELECT s.*, u.name expert FROM sections s JOIN users u ON u.id=s.expert_id WHERE project_id=? ORDER BY s.id", pid)
    rows = [[e(s["name"]), e(s["expert"]), e(s["due"]), e(s["basis"]),
             badge(s["status"], "закрыт" if s["status"] == "closed" else "в работе"), e(s["result"] or "—")] for s in sections]
    block = [f'<section class="card"><h2>Экспертные разделы</h2>{table(["Раздел", "Эксперт", "Срок", "Основание", "Статус", "Результат"], rows, "Эксперты ещё не назначены")}']
    if user["role"] == "lead" and p["lead_id"] == user["id"] and p["status"] in ("accepted", "in_review"):
        experts = [(u["id"], u["name"]) for u in svc.org_users(p["org_id"], "expert")]
        inner = (select("Раздел", "name", simple_options(sv.SECTION_NAMES)) + select("Эксперт", "expert_id", options(experts))
                 + field("Основание назначения", "basis", "Приказ №") + field("Срок", "due", soon(14), "date"))
        block.append("<h3>Назначить или заменить эксперта</h3>" + form(f"/project/{pid}/assign", csrf, inner, "Назначить", "grid"))
    history = svc.all("SELECT * FROM assignment_history WHERE project_id=? ORDER BY id", pid)
    if history and user["role"] != "customer":
        block.append("<h3>История назначений</h3><ul class='notes'>" + "".join(
            f'<li><span class="muted">{e(h["at"][:16])}</span> {e(h["text"])}</li>' for h in history) + "</ul>")
    out.append("".join(block) + "</section>")

    # формы эксперта
    for s in sections:
        if user["role"] == "expert" and s["expert_id"] == user["id"] and s["status"] == "open":
            docs = [(d["id"], f'{d["doc_type"]} v{d["version"]}') for d in svc.latest_docs(pid)]
            inner = (select("Документ (актуальная версия)", "doc_id", options(docs)) + field("Лист / узел", "sheet", required=False)
                     + select("Категория", "category", simple_options(sv.CATEGORIES, "существенное")) + field("Срок ответа", "due", soon(7), "date")
                     + area("Суть замечания", "text") + area("Нормативное основание", "basis"))
            close = form(f'/section/{s["id"]}/close', csrf, area("Экспертный результат по разделу", "result"), "Закрыть раздел", "grid")
            out.append(f'<section class="card"><h2>Раздел «{e(s["name"])}»</h2><h3>Новое замечание</h3>'
                       f'{form(f"""/section/{s["id"]}/remark""", csrf, inner, "Сохранить замечание", "grid")}<h3>Завершить раздел</h3>{close}</section>')

    # замечания
    remarks = svc.all("SELECT r.*, s.name section, s.expert_id, d.doc_type, d.version FROM remarks r JOIN sections s ON s.id=r.section_id "
                      "JOIN documents d ON d.id=r.doc_id WHERE r.project_id=? ORDER BY r.id", pid)
    if owner:
        remarks = [r for r in remarks if r["status"] != "подготовлено"]          # черновики эксперта заказчику не видны
    if user["role"] == "expert":
        remarks = [r for r in remarks if r["expert_id"] == user["id"]]
    rows = [[f'<a href="/remark/{r["id"]}">№{r["id"]}</a>', e(r["section"]), e(f'{r["doc_type"]} v{r["version"]}, {r["sheet"] or "—"}'),
             e(r["text"]), e(r["category"]), e(r["due"]), badge(r["status"])] for r in remarks]
    out.append(f'<section class="card"><h2>Замечания</h2>{table(["№", "Раздел", "Документ, лист", "Суть", "Категория", "Срок ответа", "Статус"], rows, "Замечаний нет")}</section>')

    # заключения
    conclusions = svc.all("SELECT * FROM conclusions WHERE project_id=? ORDER BY version DESC", pid)
    block = ['<section class="card"><h2>Заключение</h2>']
    if user["role"] == "lead" and p["lead_id"] == user["id"] and p["status"] in ("in_review", "conclusion", "signed"):
        block.append(form(f"/project/{pid}/conclusion", csrf, "", "Сформировать новую версию" if conclusions else "Сформировать сводное заключение"))
    for i, c in enumerate(conclusions):
        if user["role"] == "customer" and not c["signature"]:
            continue
        ok = svc.verify_conclusion(c)
        head = f'Версия {c["version"]} — ' + (f"подписана {c['signed_at'][:16]}" if c["signature"] else "не подписана")
        block.append(f'<details{" open" if i == 0 else ""}><summary>{e(head)} {badge("ok" if ok else "bad", "целостность подтверждена" if ok else "целостность нарушена")}'
                     f'</summary><pre>{e(c["text"])}</pre><p class="muted">SHA-256: <code>{e(c["sha256"])}</code></p>')
        if c["signature"]:
            meta = json.loads(c["sig_meta"])
            block.append("<dl>" + "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in meta.items())
                         + f'<dt>подпись</dt><dd><code>{e(c["signature"])}</code></dd></dl>')
        elif user["role"] == "signer" and i == 0:
            block.append(form(f'/conclusion/{c["id"]}/sign', csrf, "", "Подписать (имитация ЭЦП)"))
        block.append("</details>")
    if not conclusions:
        block.append('<p class="muted">Заключение ещё не сформировано. Для этого все разделы должны быть закрыты.</p>')
    out.append("".join(block) + "</section>")
    return "".join(out)


def remark_page(svc, user, r, p, s, csrf):
    doc = svc.one("SELECT * FROM documents WHERE id=?", r["doc_id"])
    info = [("Статус", badge(r["status"])), ("Проект", f'<a href="/project/{p["id"]}">{e(p["code"])}</a>'), ("Раздел", e(s["name"])),
            ("Документ", f'<a href="/doc/{doc["id"]}">{e(doc["doc_type"])} v{doc["version"]}</a>, лист/узел: {e(r["sheet"] or "—")}'),
            ("Суть", e(r["text"])), ("Нормативное основание", e(r["basis"])), ("Категория", e(r["category"])), ("Срок ответа", e(r["due"]))]
    out = [f'<h1>Замечание №{r["id"]}</h1><section class="card"><dl>' + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in info) + "</dl></section>"]
    events = svc.all("SELECT ev.*, u.name author, d.doc_type, d.version FROM remark_events ev JOIN users u ON u.id=ev.user_id "
                     "LEFT JOIN documents d ON d.id=ev.doc_id WHERE remark_id=? ORDER BY ev.id", r["id"])
    rows = [[e(v["at"][:16]), e(v["author"]), badge(v["action"]), e(v["text"] or "—"),
             e(f'{v["doc_type"]} v{v["version"]}' if v["doc_type"] else "—")] for v in events]
    out.append(f'<section class="card"><h2>История переписки (неизменяемая)</h2>{table(["Время", "Автор", "Действие", "Текст", "Версия документа"], rows)}</section>')

    rid = r["id"]
    actions = []
    if user["role"] == "expert" and s["expert_id"] == user["id"]:
        if r["status"] == "подготовлено":
            actions.append(form(f"/remark/{rid}/send", csrf, "", "Направить заказчику"))
        if r["status"] == "ответ получен":
            actions.append(form(f"/remark/{rid}/accept", csrf, field("Комментарий", "text", required=False), "Принять ответ", "grid"))
            actions.append(form(f"/remark/{rid}/reject", csrf, field("Причина отклонения", "text"), "Не принять", "grid"))
        if r["status"] == "принято":
            actions.append(form(f"/remark/{rid}/close", csrf, "", "Закрыть замечание"))
    if user["role"] == "customer" and r["status"] in ("направлено", "не принято"):
        docs = [("", "без файла")] + [(d["id"], f'{d["doc_type"]} v{d["version"]}') for d in svc.latest_docs(p["id"])]
        inner = area("Ответ", "text") + select("Приложить актуальную версию", "doc_id", options(docs))
        actions.append(form(f"/remark/{rid}/answer", csrf, inner, "Отправить ответ", "grid"))
    if actions:
        out.append('<section class="card"><h2>Действия</h2>' + "".join(actions) + "</section>")
    return "".join(out)


def users_page(svc, user, csrf):
    if user["role"] == "sysadmin":
        people = svc.all("SELECT u.*, o.name org FROM users u LEFT JOIN orgs o ON o.id=u.org_id ORDER BY o.name, u.name")
        roles = list(sv.ROLES.items())
        orgs = [("", "— без организации —")] + [(o["id"], o["name"]) for o in svc.all("SELECT * FROM orgs ORDER BY name")]
    else:
        people = svc.all("SELECT u.*, o.name org FROM users u JOIN orgs o ON o.id=u.org_id WHERE u.org_id=? ORDER BY u.name", user["org_id"])
        roles = [(k, v) for k, v in sv.ROLES.items() if k in sv.ORG_ROLES]
        orgs = [(user["org_id"], people[0]["org"])]
    rows = []
    for u in people:
        toggle = "" if u["id"] == user["id"] else form(f'/users/{u["id"]}/toggle', csrf, "", "Заблокировать" if u["active"] else "Разблокировать", "inline")
        rows.append([e(u["name"]), e(u["login"]), e(sv.ROLES[u["role"]]), e(u["org"] or "—"),
                     e(f'{u["attest_sections"].replace(";", ", ")} до {u["attest_until"]}' if u["attest_sections"] else "—"),
                     e(u["conflicts"] or "—"), badge("ok" if u["active"] else "bad", "активен" if u["active"] else "заблокирован"), toggle])
    inner = (field("ФИО", "name") + field("Логин", "login") + field("Пароль (от 8 символов)", "password", kind="password")
             + select("Роль", "role", options(roles)) + select("Организация", "org_id", options(orgs))
             + field("Аттестат по разделам (через ;)", "attest_sections", required=False) + field("Аттестат действует до", "attest_until", "", "date", False)
             + field("Конфликт интересов: компании (через ;)", "conflicts", required=False))
    return (f'<h1>Пользователи</h1><section class="card">{table(["ФИО", "Логин", "Роль", "Организация", "Аттестат", "Конфликты", "Состояние", ""], rows)}</section>'
            f'<section class="card"><h2>Новая учётная запись</h2>{form("/users/create", csrf, inner, "Создать", "grid")}</section>')


def reports_page(svc, user):
    d = svc.report(user)
    parts = ['<h1>Отчёты</h1>']
    if user["role"] in ("sysadmin", "auditor"):
        parts.append('<p class="flash info">Агрегированная аналитика Палаты: только количество и статусы, без экспертных материалов.</p>')
    parts.append('<div class="two"><section class="card"><h2>Дела по статусам</h2>'
                 + table(["Статус", "Количество"], [[e(sv.PROJECT_STATUSES[r["status"]]), r["n"]] for r in d["statuses"]]) + "</section>")
    parts.append('<section class="card"><h2>Организации</h2>' + table(["Организация", "Всего дел", "В работе", "Подписано"],
                 [[e(r["name"]), r["total"], r["active"] or 0, r["signed"] or 0] for r in d["orgs"]]) + "</section></div>")
    parts.append('<div class="two"><section class="card"><h2>Сроки экспертизы</h2>' + table(["Дело", "Срок", "Статус"],
                 [[e(r["code"]), e(r["deadline"]), e(sv.PROJECT_STATUSES[r["status"]])] for r in d["deadlines"]]) + "</section>")
    if user["role"] in ("org_admin", "lead"):
        parts.append('<section class="card"><h2>Нагрузка экспертов</h2>' + table(["Эксперт", "Разделов", "Открытых"],
                     [[e(r["name"]), r["sections"], r["open"]] for r in d["load"]]) + "</section></div>")
        parts.append('<section class="card"><h2>Просроченные разделы</h2>' + table(["Дело", "Раздел", "Срок", "Эксперт"],
                     [[e(r["code"]), e(r["name"]), e(r["due"]), e(r["expert"])] for r in d["overdue"]], "Просрочек нет") + "</section>")
    else:
        parts.append('<section class="card"><h2>Технические сбои обмена</h2>' + table(["Корреляционный ID", "Попыток", "Ошибка", "Время"],
                     [[f'<code>{e(r["correlation_id"][:13])}…</code>', r["attempts"], e(r["error"]), e(r["answered_at"])] for r in d["failures"]], "Сбоев нет") + "</section></div>")
    parts.append('<p><a class="button" href="/reports.csv">Выгрузить отчёт (CSV)</a></p>')
    return "".join(parts)


def audit_page(svc, user):
    rows = [[a["id"], e(a["at"]), e(a["user_name"] or "—"), e(a["action"]), e(a["object"]), e(a["details"]),
             f'<code title="{e(a["hash"])}">{e(a["hash"][:10])}…</code>'] for a in svc.audit_rows(user)]
    ok = svc.verify_audit()
    return (f'<h1>Журнал аудита</h1><p>{badge("ok" if ok else "bad", "Цепочка хешей цела" if ok else "Цепочка хешей нарушена")} '
            f'<a class="button" href="/audit.csv">Выгрузить (CSV)</a></p><section class="card">'
            f'{table(["№", "Время", "Пользователь", "Действие", "Объект", "Подробности", "Хеш"], rows)}</section>')


def portal_page(svc, user, csrf):
    rows = [[e(m["code"]), f'<code>{e(m["correlation_id"])}</code>', e(m["kind"]), badge(m["status"]), m["attempts"],
             e(m["sent_at"] or "—"), e(m["answered_at"] or "—"), e(m["response"] or m["error"] or "—")] for m in svc.outbox(user)]
    actions = ""
    if user["role"] == "sysadmin":
        actions = (form("/portal/send", csrf, "", "Отправить очередь", "inline")
                   + form("/portal/toggle", csrf, "", "Выключить имитацию сбоя" if svc.portal.fail else "Включить имитацию сбоя", "inline"))
    return (f'<h1>Обмен с государственным Порталом</h1><p class="flash info">Официальные API Портала не предоставлены: используется тестовый эмулятор. '
            f'Сейчас: {"имитируется сбой" if svc.portal.fail else "Портал отвечает"}.</p>{actions}<section class="card">'
            f'{table(["Дело", "Корреляционный ID", "Сообщение", "Статус", "Попыток", "Отправлено", "Ответ получен", "Квитанция / ошибка"], rows, "Очередь пуста")}</section>')
