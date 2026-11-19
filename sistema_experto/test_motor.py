"""Pruebas del sistema experto con hechos escritos a mano (sin modelo de lenguaje).

Un caso por cada pull request del banco ficticio. Ejecutar en la raíz del repositorio:
    python -m pytest sistema_experto
"""
from motor import inferir

# Hechos de un cambio sin nada riesgoso; cada caso cambia solo lo que le corresponde.
BASE = {
    "acceso_por_id": False, "verifica_propietario": True,
    "es_login": False, "limita_intentos": False,
    "usa_sql_con_entrada": False, "actualiza_objeto_con_cuerpo": False,
    "secreto_en_codigo": False,
    "escribe_log": False, "dato_en_log": "ninguno",
    "operacion": "otra", "registra_auditoria": False,
    "dato": "ninguno", "exposicion": "internet",
}


def cwes(cambios: dict) -> set:
    return {a["cwe"] for a in inferir({**BASE, **cambios})["amenazas"]}


def test_pr1_consulta_saldo_sin_verificar_propietario():
    assert cwes({"acceso_por_id": True, "verifica_propietario": False,
                 "operacion": "consulta", "dato": "financiero"}) == {"CWE-639"}


def test_pr2_login_sin_limite_y_con_secreto():
    assert cwes({"es_login": True, "secreto_en_codigo": True,
                 "operacion": "login", "dato": "credencial"}) == {"CWE-307", "CWE-798"}


def test_pr3_transferencia_con_asignacion_masiva_y_auditoria():
    assert cwes({"actualiza_objeto_con_cuerpo": True, "operacion": "transferencia",
                 "registra_auditoria": True, "dato": "financiero"}) == {"CWE-915"}


def test_pr4_busqueda_con_sql_concatenado():
    assert cwes({"usa_sql_con_entrada": True, "operacion": "busqueda", "dato": "financiero"}) == {"CWE-89"}


def test_pr5_log_con_credenciales():
    assert cwes({"escribe_log": True, "dato_en_log": "credencial", "operacion": "registro"}) == {"CWE-532"}


def test_pr6_cambio_de_idioma_sin_hallazgos():
    resultado = inferir({**BASE, "operacion": "configuracion"})
    assert resultado["amenazas"] == []
    assert resultado["hechos"]["conclusion"] == "sin hallazgos"
    assert [p["regla"] for p in resultado["traza"]] == ["R11"]


def test_acceso_por_id_que_si_verifica_propietario_no_es_amenaza():
    assert cwes({"acceso_por_id": True, "verifica_propietario": True, "dato": "financiero"}) == set()


def test_transferencia_sin_auditoria_es_repudio():
    assert cwes({"operacion": "transferencia", "dato": "financiero"}) == {"CWE-778"}


def test_encadenamiento_amenaza_prioridad_notificacion():
    resultado = inferir({**BASE, "usa_sql_con_entrada": True, "dato": "financiero"})
    assert resultado["hechos"]["prioridad"] == "alta"
    assert resultado["hechos"]["notificar"] is True
    assert [p["regla"] for p in resultado["traza"]] == ["R3", "R8", "R10"]


def test_amenaza_sin_dato_sensible_queda_en_prioridad_media_y_no_notifica():
    resultado = inferir({**BASE, "secreto_en_codigo": True, "exposicion": "interna"})
    assert resultado["hechos"]["prioridad"] == "media"
    assert "notificar" not in resultado["hechos"]
