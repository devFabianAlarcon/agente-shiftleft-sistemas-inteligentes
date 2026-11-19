"""Base de conocimiento del sistema experto: las reglas SI ... ENTONCES.

Cada regla es un dato (no código): una lista de condiciones sobre los hechos del cambio
y una conclusión. El motor de inferencia (motor.py) las interpreta.

Condición: (atributo, operador, valor)
    "es"     el hecho vale exactamente eso          ("es_login", "es", True)
    "en"     el hecho es uno de varios valores      ("dato", "en", ["financiero", "personal"])
    "falta"  el hecho todavía no tiene valor        ("prioridad", "falta", None)

Conclusión: una de dos
    {"amenaza": {...}}   agrega una amenaza con su CWE, control y tipo de prueba
    {"hecho": (a, v)}    agrega un hecho nuevo, que puede activar otras reglas

Hechos de entrada (los extrae el modelo de lenguaje a partir del diff):
    acceso_por_id                 lee o cambia un objeto con un identificador que llega en la petición
    verifica_propietario          comprueba que ese objeto pertenece al usuario autenticado
    es_login                      el cambio implementa el inicio de sesión
    limita_intentos               limita o bloquea los intentos fallidos de autenticación
    usa_sql_con_entrada           arma SQL concatenando o interpolando datos de la petición
    actualiza_objeto_con_cuerpo   copia el cuerpo de la petición a un objeto sin lista de campos permitidos
    secreto_en_codigo             hay una clave, contraseña o token escrito en el código
    escribe_log                   el cambio escribe en un log
    dato_en_log                   ninguno | personal | credencial | financiero
    operacion                     consulta | login | transferencia | busqueda | registro | configuracion | otra
    registra_auditoria            deja registro de auditoría de la operación
    dato                          dato principal que maneja el cambio: financiero | personal | credencial | ninguno
    exposicion                    internet (lo usan los clientes) | interna
"""

REGLAS = [
    # --- Nivel 1: de los hechos del código a las amenazas -------------------------------
    {
        "id": "R1", "nombre": "Acceso a objetos ajenos",
        "si": [("acceso_por_id", "es", True), ("verifica_propietario", "es", False),
               ("dato", "en", ["financiero", "personal"])],
        "entonces": {"amenaza": {
            "stride": "Divulgación de información", "cwe": "CWE-639",
            "nombre": "Acceso a objetos de otro usuario (BOLA/IDOR)",
            "control": "Verificar que el objeto pertenece al usuario autenticado antes de devolverlo o modificarlo",
            "tipo_prueba": "DAST"}},
    },
    {
        "id": "R2", "nombre": "Inicio de sesión sin límite de intentos",
        "si": [("es_login", "es", True), ("limita_intentos", "es", False)],
        "entonces": {"amenaza": {
            "stride": "Suplantación", "cwe": "CWE-307",
            "nombre": "Sin límite de intentos de autenticación",
            "control": "Limitar o bloquear temporalmente los intentos fallidos de inicio de sesión",
            "tipo_prueba": "DAST"}},
    },
    {
        "id": "R3", "nombre": "SQL armado con datos de la petición",
        "si": [("usa_sql_con_entrada", "es", True)],
        "entonces": {"amenaza": {
            "stride": "Manipulación", "cwe": "CWE-89",
            "nombre": "Inyección SQL",
            "control": "Usar consultas parametrizadas; nunca concatenar datos de la petición en el SQL",
            "tipo_prueba": "SAST"}},
    },
    {
        "id": "R4", "nombre": "Objeto actualizado con todo el cuerpo de la petición",
        "si": [("actualiza_objeto_con_cuerpo", "es", True)],
        "entonces": {"amenaza": {
            "stride": "Elevación de privilegios", "cwe": "CWE-915",
            "nombre": "Asignación masiva de atributos",
            "control": "Aceptar solo una lista explícita de campos modificables por el cliente",
            "tipo_prueba": "unitaria"}},
    },
    {
        "id": "R5", "nombre": "Secreto escrito en el código",
        "si": [("secreto_en_codigo", "es", True)],
        "entonces": {"amenaza": {
            "stride": "Suplantación", "cwe": "CWE-798",
            "nombre": "Credencial o clave escrita en el código fuente",
            "control": "Leer el secreto de una variable de entorno o de un gestor de secretos",
            "tipo_prueba": "SAST"}},
    },
    {
        "id": "R6", "nombre": "Dato sensible en el log",
        "si": [("escribe_log", "es", True), ("dato_en_log", "en", ["personal", "credencial", "financiero"])],
        "entonces": {"amenaza": {
            "stride": "Divulgación de información", "cwe": "CWE-532",
            "nombre": "Información sensible en archivos de log",
            "control": "Enmascarar o excluir los datos sensibles antes de escribir el log",
            "tipo_prueba": "unitaria"}},
    },
    {
        "id": "R7", "nombre": "Transferencia sin registro de auditoría",
        "si": [("operacion", "es", "transferencia"), ("registra_auditoria", "es", False)],
        "entonces": {"amenaza": {
            "stride": "Repudio", "cwe": "CWE-778",
            "nombre": "Registro insuficiente de la operación",
            "control": "Dejar registro de auditoría con quién, cuándo y cuánto de cada transferencia",
            "tipo_prueba": "unitaria"}},
    },
    # --- Nivel 2: de las amenazas a la prioridad ----------------------------------------
    {
        "id": "R8", "nombre": "Amenaza sobre dinero o credenciales expuesta a clientes",
        "si": [("hay_amenaza", "es", True), ("dato", "en", ["financiero", "credencial"]),
               ("exposicion", "es", "internet")],
        "entonces": {"hecho": ("prioridad", "alta")},
    },
    {
        "id": "R9", "nombre": "Cualquier otra amenaza",
        "si": [("hay_amenaza", "es", True), ("prioridad", "falta", None)],
        "entonces": {"hecho": ("prioridad", "media")},
    },
    # --- Nivel 3: de la prioridad a la acción -------------------------------------------
    {
        "id": "R10", "nombre": "Prioridad alta se notifica",
        "si": [("prioridad", "es", "alta")],
        "entonces": {"hecho": ("notificar", True)},
    },
    # --- Control de falsos positivos ----------------------------------------------------
    {
        "id": "R11", "nombre": "Ninguna regla de amenaza se cumplió",
        "si": [("hay_amenaza", "es", False)],
        "entonces": {"hecho": ("conclusion", "sin hallazgos")},
    },
]
