"""Motor de inferencia: encadenamiento hacia adelante sobre las reglas de reglas.py.

Parte de los hechos conocidos y repite un ciclo de tres pasos hasta que no queda nada
por concluir:

    1. Emparejar:  buscar las reglas cuyas condiciones se cumplen con lo que hay en la
                   memoria de trabajo (el "conjunto conflicto").
    2. Elegir:     tomar una sola, la primera en el orden en que están escritas.
    3. Actuar:     agregar su conclusión a la memoria (una amenaza o un hecho nuevo).

Lo que una regla agrega puede hacer que otra se cumpla en el ciclo siguiente:

    hechos del código --R1..R7--> amenazas --R8,R9--> prioridad --R10--> notificar

Cada regla se activa una sola vez.

Demostración (en la raíz del repositorio):
    python sistema_experto/motor.py
"""
from reglas import REGLAS


def _se_cumple(condicion, memoria) -> bool:
    atributo, operador, valor = condicion
    actual = memoria.get(atributo)
    if operador == "es":
        return actual == valor
    if operador == "en":
        return actual in valor
    if operador == "falta":
        return actual is None
    raise ValueError(f"Operador desconocido: {operador}")


def inferir(hechos: dict, reglas=REGLAS) -> dict:
    """Aplica las reglas a los hechos y devuelve amenazas, memoria final y traza."""
    memoria = dict(hechos)      # memoria de trabajo: empieza con los hechos de entrada
    amenazas = []
    traza = []                  # qué regla se activó en cada ciclo y por qué
    activadas = set()
    ciclo = 0

    while True:
        # 1. Emparejar: reglas aún no usadas cuyas condiciones se cumplen todas.
        candidatas = [r for r in reglas
                      if r["id"] not in activadas and all(_se_cumple(c, memoria) for c in r["si"])]

        if not candidatas:
            if "hay_amenaza" not in memoria:
                # Ninguna regla de amenaza se cumplió: eso también es un hecho (lo usa R11).
                memoria["hay_amenaza"] = False
                continue
            break               # ya no hay nada más que concluir

        # 2. Elegir: la primera según el orden de la base de conocimiento.
        regla = candidatas[0]
        ciclo += 1
        activadas.add(regla["id"])
        porque = [f"{atributo} = {memoria.get(atributo)}" for atributo, _, _ in regla["si"]]

        # 3. Actuar: la conclusión entra a la memoria de trabajo.
        conclusion = regla["entonces"]
        if "amenaza" in conclusion:
            amenaza = {"regla": regla["id"], **conclusion["amenaza"]}
            amenazas.append(amenaza)
            memoria["hay_amenaza"] = True
            concluye = f"amenaza {amenaza['cwe']} ({amenaza['nombre']})"
        else:
            atributo, valor = conclusion["hecho"]
            memoria[atributo] = valor
            concluye = f"{atributo} = {valor}"

        traza.append({"ciclo": ciclo, "regla": regla["id"], "nombre": regla["nombre"],
                      "candidatas": [r["id"] for r in candidatas],
                      "porque": porque, "concluye": concluye})

    return {"amenazas": amenazas, "hechos": memoria, "traza": traza}


def explicar(resultado: dict) -> str:
    """Traza legible: por qué se llegó a cada conclusión."""
    lineas = []
    for paso in resultado["traza"]:
        lineas.append(f"Ciclo {paso['ciclo']} · se cumplen {', '.join(paso['candidatas'])} · se activa "
                      f"{paso['regla']} ({paso['nombre']})")
        lineas.append(f"    SI {' Y '.join(paso['porque'])}")
        lineas.append(f"    ENTONCES {paso['concluye']}")
    return "\n".join(lineas)


if __name__ == "__main__":
    # Hechos del PR 2 (inicio de sesión), escritos a mano para la demostración.
    hechos_login = {
        "acceso_por_id": False, "verifica_propietario": False,
        "es_login": True, "limita_intentos": False,
        "usa_sql_con_entrada": False, "actualiza_objeto_con_cuerpo": False,
        "secreto_en_codigo": True,
        "escribe_log": False, "dato_en_log": "ninguno",
        "operacion": "login", "registra_auditoria": False,
        "dato": "credencial", "exposicion": "internet",
    }
    resultado = inferir(hechos_login)
    print(explicar(resultado))
    print()
    print("Amenazas:", [a["cwe"] for a in resultado["amenazas"]])
    print("Prioridad:", resultado["hechos"].get("prioridad"), "· Notificar:", resultado["hechos"].get("notificar", False))
