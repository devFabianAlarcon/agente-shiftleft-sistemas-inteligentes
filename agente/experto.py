"""Nivel 3: el sistema experto integrado al pipeline de LangChain.

Aquí el modelo de lenguaje ya no decide qué amenazas hay. El trabajo se reparte así:

    1. El modelo OBSERVA:  responde 13 preguntas concretas sobre el diff (los "hechos").
    2. Las reglas DECIDEN: el motor de inferencia deduce amenaza, CWE, control, tipo de
                           prueba, prioridad y si se notifica (sistema_experto/).
    3. El modelo REDACTA:  escribe el componente, la descripción y el criterio Gherkin
                           de cada amenaza que las reglas concluyeron.

Los pasos 1 y 3 son cadenas LCEL (prompt | modelo con salida estructurada).
"""
import sys
import time
from pathlib import Path
from typing import Literal

from langchain_core.prompts import ChatPromptTemplate
from pydantic import BaseModel, Field

# El sistema experto vive en su propia carpeta, al lado de agente/.
sys.path.append(str(Path(__file__).parent.parent / "sistema_experto"))
from motor import explicar, inferir  # noqa: E402

from agente import HUMANO, MAX_INTENTOS, Hallazgo, Informe  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Hechos: lo que el modelo debe observar en el diff. Son las entradas de las reglas.
# ---------------------------------------------------------------------------
class Hechos(BaseModel):
    acceso_por_id: bool = Field(description="Lee o cambia un objeto usando un identificador que llega en la petición (URL, parámetro o cuerpo)")
    verifica_propietario: bool = Field(description="Comprueba que ese objeto pertenece al usuario autenticado (por ejemplo, filtra también por el usuario). False si no lo comprueba o no aplica")
    es_login: bool = Field(description="El cambio implementa el inicio de sesión con usuario y contraseña")
    limita_intentos: bool = Field(description="Limita o bloquea los intentos fallidos de autenticación. False si no lo hace o no aplica")
    usa_sql_con_entrada: bool = Field(description="Arma una sentencia SQL concatenando o interpolando datos de la petición (f-string, +, format). False si usa parámetros con ?")
    actualiza_objeto_con_cuerpo: bool = Field(description="Copia el cuerpo completo de la petición a un objeto o diccionario sin una lista de campos permitidos (por ejemplo objeto.update(datos))")
    secreto_en_codigo: bool = Field(description="Hay una clave, contraseña o token escrito como texto fijo en el código")
    escribe_log: bool = Field(description="El cambio escribe en un log o registro de eventos")
    dato_en_log: Literal["ninguno", "personal", "credencial", "financiero"] = Field(description="Dato más sensible que puede quedar escrito en el log; credencial si registra el cuerpo completo de peticiones que pueden traer contraseñas")
    operacion: Literal["consulta", "login", "transferencia", "busqueda", "registro", "configuracion", "otra"] = Field(description="Operación principal que agrega el cambio")
    registra_auditoria: bool = Field(description="Deja un registro de auditoría de la operación. False si no lo hace o no aplica")
    dato: Literal["financiero", "personal", "credencial", "ninguno"] = Field(description="Dato principal que maneja el cambio: financiero (saldos, movimientos, transferencias), credencial (contraseñas, tokens, claves), personal (documento, nombre) o ninguno")
    exposicion: Literal["internet", "interna"] = Field(description="internet si es un endpoint de la API que usan los clientes; interna si no")


PROMPT_HECHOS = ChatPromptTemplate.from_messages([
    ("system",
     "Eres un analista de seguridad de aplicaciones que revisa un pull request de una API bancaria. "
     "No busques vulnerabilidades ni des opiniones: solo describe lo que hace el código. "
     "Responde cada campo con base ÚNICAMENTE en las líneas que el diff agrega (las que empiezan con +). "
     "Si el diff no muestra algo, responde false o ninguno."),
    ("human", HUMANO),
])


# ---------------------------------------------------------------------------
# 3. Redacción: el modelo escribe lo que depende del código concreto del PR.
# ---------------------------------------------------------------------------
class Detalle(BaseModel):
    regla: str = Field(description="Identificador de la regla que produjo la amenaza, por ejemplo R2")
    componente: str = Field(description="Archivo y función o endpoint afectado")
    descripcion: str = Field(description="Cómo se manifiesta la amenaza en este cambio, en una o dos frases")
    criterio_gherkin: str = Field(description="Criterio de aceptación verificable: Dado / Cuando / Entonces, en español")


class Redaccion(BaseModel):
    detalles: list[Detalle]


PROMPT_REDACCION = ChatPromptTemplate.from_messages([
    ("system",
     "Un sistema experto ya determinó las amenazas de este pull request. No agregues ni quites amenazas. "
     "Para CADA amenaza de la lista escribe: el componente afectado, una descripción breve de cómo "
     "aparece en este cambio y un criterio de aceptación de seguridad en formato Gherkin "
     "(Dado / Cuando / Entonces), en español, que compruebe que el control indicado está aplicado."),
    ("human", "Amenazas determinadas:\n{amenazas}\n\n" + HUMANO),
])


def _con_reintentos(cadena, entrada):
    """Ejecuta una cadena; si el modelo falla o no devuelve el formato, lo intenta de nuevo."""
    for intento in range(1, MAX_INTENTOS + 1):
        try:
            salida = cadena.invoke(entrada)
            if salida is not None:
                return salida, intento
        except Exception as error:      # negativa del modelo, formato inválido, error del servicio
            print(f"[Reintento] intento {intento} de {MAX_INTENTOS}: {type(error).__name__}")
    return None, MAX_INTENTOS


def analizar_con_reglas(pr: dict, llm, mostrar_traza: bool = True) -> dict:
    """Analiza un PR con el sistema experto. Devuelve lo mismo que analizar_pr, más los hechos."""
    traza = []

    def registrar(tipo: str, texto: str):
        traza.append((tipo, texto))
        if mostrar_traza:
            print(f"[{tipo}] {texto}\n")

    inicio = time.time()

    def terminar(informe, intentos, hechos=None, inferencia=None):
        return {"pr": pr, "informe": informe, "traza": traza, "intentos": intentos,
                "segundos": round(time.time() - inicio, 1), "hechos": hechos, "inferencia": inferencia}

    # Paso 1: el modelo observa el diff y llena los hechos.
    extraer = PROMPT_HECHOS | llm.with_structured_output(Hechos)
    hechos, intentos = _con_reintentos(extraer, pr)
    if hechos is None:
        registrar("Error", "el modelo no entregó los hechos del cambio")
        return terminar(Informe(analisis_realizado=False), intentos)
    hechos = hechos.model_dump()
    registrar("Hechos", ", ".join(f"{nombre} = {valor}" for nombre, valor in hechos.items()))

    # Paso 2: las reglas deciden (sin modelo de lenguaje).
    inferencia = inferir(hechos)
    registrar("Inferencia", "\n" + explicar(inferencia))
    amenazas = inferencia["amenazas"]
    if not amenazas:
        return terminar(Informe(analisis_realizado=True), intentos, hechos, inferencia)

    # Paso 3: el modelo redacta componente, descripción y Gherkin de cada amenaza.
    lista = "\n".join(f"- {a['regla']}: {a['cwe']} {a['nombre']}. Control: {a['control']}" for a in amenazas)
    redactar = PROMPT_REDACCION | llm.with_structured_output(Redaccion)
    redaccion, intentos_redaccion = _con_reintentos(redactar, {**pr, "amenazas": lista})
    detalles = {d.regla: d for d in redaccion.detalles} if redaccion else {}
    if not detalles:
        registrar("Aviso", "el modelo no redactó los criterios; se entregan las amenazas sin Gherkin")

    prioridad = inferencia["hechos"]["prioridad"]     # la decidieron R8 o R9
    hallazgos = []
    for amenaza in amenazas:
        detalle = detalles.get(amenaza["regla"])
        hallazgos.append(Hallazgo(
            stride=amenaza["stride"],
            componente=detalle.componente if detalle else "",
            descripcion=detalle.descripcion if detalle else amenaza["nombre"],
            cwe=amenaza["cwe"],
            control=f"{amenaza['control']} (regla {amenaza['regla']})",
            criterio_gherkin=detalle.criterio_gherkin if detalle else "",
            tipo_prueba=amenaza["tipo_prueba"],
            prioridad=prioridad,
        ))
        if detalle:
            registrar("Redacción", f"{amenaza['regla']} {amenaza['cwe']}: {detalle.criterio_gherkin}")

    return terminar(Informe(analisis_realizado=True, hallazgos=hallazgos),
                    max(intentos, intentos_redaccion), hechos, inferencia)
