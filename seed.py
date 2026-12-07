"""Демонстрационные данные: две экспертные организации, все роли и несколько дел на разных стадиях.
Все названия и люди вымышленные."""
from datetime import date, timedelta

PASSWORD = "Demo!2026"
ALL = "Архитектурные решения;Конструктивные решения;Инженерные сети;Сметная документация;Пожарная безопасность"


def days(n):
    return (date.today() + timedelta(days=n)).isoformat()


def fill(svc):
    with svc.lock:
        a = svc.run("INSERT INTO orgs(name,bin) VALUES(?,?)", "ТОО «Тест-Экспертиза Альфа»", "000000000001")
        b = svc.run("INSERT INTO orgs(name,bin) VALUES(?,?)", "ТОО «Тест-Экспертиза Бета»", "000000000002")
        svc.con.commit()

    def user(org, login, name, role, **kw):
        uid = svc.create_user(None, org, login, name, role, PASSWORD, **kw)
        return svc.user(uid)

    operator = user(None, "operator", "Оператор Системы", "sysadmin")
    user(None, "auditor", "Аудитор Палаты", "auditor")
    customer = user(None, "customer", "Асхат Заказчиков", "customer")
    customer2 = user(None, "customer2", "Дана Проектова", "customer")
    admin_a = user(a, "alpha.admin", "Гульнара Админова", "org_admin")
    lead_a = user(a, "alpha.lead", "Руслан Ведущий", "lead")
    exp1 = user(a, "alpha.expert1", "Мурат Конструкторов", "expert", attest_sections=ALL, attest_until=days(400))
    exp2 = user(a, "alpha.expert2", "Сауле Сметная", "expert", attest_sections="Сметная документация;Инженерные сети", attest_until=days(200))
    user(a, "alpha.expert3", "Тимур Связанный", "expert", attest_sections=ALL, attest_until=days(300), conflicts="ТОО «Пример Строй»")
    signer_a = user(a, "alpha.signer", "Ермек Директоров", "signer")
    admin_b = user(b, "beta.admin", "Алия Админова", "org_admin")
    lead_b = user(b, "beta.lead", "Нурлан Ведущий", "lead")
    user(b, "beta.expert", "Жанна Экспертова", "expert", attest_sections=ALL, attest_until=days(250))
    user(b, "beta.signer", "Болат Директоров", "signer")

    def project(cust, name, customer_name, org):
        pid = svc.create_project(cust, name, customer_name, "ТОО «Тест-Проект»", "г. Астана, район Есиль", "ПСД",
                                 "Комплексная вневедомственная экспертиза", org)
        for doc_type, filename, text in (("Пояснительная записка", "zapiska.txt", "Пояснительная записка"),
                                         ("Проектная документация", "project.txt", "Проектная документация"),
                                         ("Смета", "smeta.txt", "Сметный расчёт")):
            svc.upload(cust, pid, doc_type, filename, f"{text}: {name} (тестовый файл)".encode(), "конфиденциальные")
        svc.submit(cust, pid)
        return pid

    def remark(expert, pid, section, text, basis, category="существенное"):
        sec = svc.one("SELECT * FROM sections WHERE project_id=? AND name=?", pid, section)
        doc = [d for d in svc.latest_docs(pid) if d["doc_type"] == "Проектная документация"][0]
        return svc.create_remark(expert, sec["id"], doc["id"], "лист 4", text, basis, category, days(7))

    # дело 1: полностью пройдено до подписанного заключения
    p1 = project(customer, "Школа на 900 мест (тестовый объект)", "ТОО «Пример Строй»", a)
    svc.accept(admin_a, p1, lead_a["id"], days(30))
    svc.assign_section(lead_a, p1, "Конструктивные решения", exp1["id"], "Приказ № 1-тест", days(10))
    svc.assign_section(lead_a, p1, "Сметная документация", exp2["id"], "Приказ № 1-тест", days(10))
    r = remark(exp1, p1, "Конструктивные решения", "Не указана марка бетона фундаментной плиты", "СН РК (тестовая ссылка), п. 5.2")
    svc.send_remark(exp1, r)
    new_doc = svc.upload(customer, p1, "Проектная документация", "project_v2.txt", "Проектная документация, версия 2: марка бетона В25".encode(), "конфиденциальные")
    svc.answer_remark(customer, r, "Марка бетона В25 добавлена в версию 2.", new_doc)
    svc.decide_remark(exp1, r, True, "Исправление внесено")
    svc.close_remark(exp1, r)
    for expert, name, result in ((exp1, "Конструктивные решения", "положительный, замечания устранены"),
                                 (exp2, "Сметная документация", "положительный, замечаний нет")):
        svc.close_section(expert, svc.one("SELECT id FROM sections WHERE project_id=? AND name=?", p1, name)["id"], result)
    cid = svc.form_conclusion(lead_a, p1)
    svc.sign(signer_a, cid)
    svc.portal.fail = True
    svc.process_outbox(operator)           # первая попытка — имитация сбоя
    svc.portal.fail = False

    # дело 2: на экспертизе, замечания в разных статусах
    p2 = project(customer, "Поликлиника на 250 посещений (тестовый объект)", "ТОО «Пример Строй»", a)
    svc.accept(admin_a, p2, lead_a["id"], days(25))
    svc.assign_section(lead_a, p2, "Конструктивные решения", exp1["id"], "Приказ № 2-тест", days(12))
    svc.assign_section(lead_a, p2, "Инженерные сети", exp2["id"], "Приказ № 2-тест", days(12))
    r1 = remark(exp1, p2, "Конструктивные решения", "Отсутствует расчёт снеговой нагрузки на покрытие", "СП РК (тестовая ссылка), п. 10.1", "критическое")
    svc.send_remark(exp1, r1)
    r2 = remark(exp2, p2, "Инженерные сети", "Не согласованы точки подключения водопровода", "Технические условия (тестовые)")
    svc.send_remark(exp2, r2)
    svc.answer_remark(customer, r2, "Прикладываем уточнённую схему подключения.")
    remark(exp1, p2, "Конструктивные решения", "Уточнить шаг колонн в осях 3–5", "СН РК (тестовая ссылка), п. 7.4", "рекомендация")

    # дело 3: другая организация (для проверки изоляции данных)
    p3 = project(customer2, "Жилой комплекс, блок А (тестовый объект)", "ТОО «Другой Заказчик»", b)
    svc.accept(admin_b, p3, lead_b["id"], days(40))
