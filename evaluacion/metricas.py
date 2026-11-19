"""Calcula las métricas de las tres configuraciones contra la verdad de referencia.

Lee las matrices de trazabilidad (todas tienen las mismas 16 columnas):
    resultados/eval_langchain.csv   Nivel 2 (de correr_langchain.py)
    resultados/eval_experto.csv     Nivel 3 (de correr_langchain.py)
    resultados/matriz_n8n.csv       Nivel 1 (exportada de Google Sheets: Archivo > Descargar > CSV)
y los registros de corridas (tiempo y éxito):
    resultados/corridas.csv         Niveles 2 y 3
    resultados/corridas_n8n.csv     Nivel 1 (opcional; columnas: numero_pr, segundos, exito)

Uso (en la raíz del repositorio):
    python evaluacion/metricas.py

Criterios:
- Un hallazgo acierta si su CWE es el sembrado en ese PR ("estricto"), o también si es su
  padre o hijo directo según el catálogo de MITRE ("flexible"; por ejemplo CWE-321 es hijo
  de CWE-798).
- Un hallazgo sin CWE nunca cuenta como acierto.
- Un CWE es inválido si no existe en MITRE o está marcado como DEPRECATED.
"""
import csv
import json
import statistics
import time
from itertools import combinations
from pathlib import Path

import requests

CARPETA = Path(__file__).resolve().parent
RESULTADOS = CARPETA / "resultados"
CACHE_CWE = RESULTADOS / "cache_cwe.json"

CONFIGURACIONES = [
    ("n8n (Nivel 1)", "matriz_n8n.csv", None),
    ("LangChain (Nivel 2)", "eval_langchain.csv", "langchain"),
    ("LangChain + sistema experto (Nivel 3)", "eval_experto.csv", "experto"),
]

# ---------------------------------------------------------------------------
# Catálogo CWE de MITRE (con caché en disco para no consultarlo en cada cálculo)
# ---------------------------------------------------------------------------
_cache = json.loads(CACHE_CWE.read_text()) if CACHE_CWE.exists() else {}


def ficha_cwe(cwe: str) -> dict:
    """{'existe': bool, 'obsoleto': bool, 'relacionados': [CWE padres directos]}"""
    if cwe not in _cache:
        url = f"https://cwe-api.mitre.org/api/v1/cwe/weakness/{cwe.split('-')[1]}"
        for intento in range(5):        # la API de MITRE a veces corta la conexión
            try:
                r = requests.get(url, timeout=30)
                if r.status_code in (200, 404):
                    break
            except requests.RequestException:
                pass
            time.sleep(3 * (intento + 1))
        else:
            raise RuntimeError(f"No se pudo consultar {cwe} en MITRE; vuelve a ejecutar más tarde")
        if r.status_code == 404:
            _cache[cwe] = {"existe": False, "obsoleto": False, "relacionados": []}
        else:
            d = r.json()["Weaknesses"][0]
            padres = {f"CWE-{x['CweID']}" for x in d.get("RelatedWeaknesses", []) if x["Nature"] == "ChildOf"}
            _cache[cwe] = {"existe": True, "obsoleto": d["Name"].upper().startswith("DEPRECATED"),
                           "relacionados": sorted(padres)}
        RESULTADOS.mkdir(parents=True, exist_ok=True)
        CACHE_CWE.write_text(json.dumps(_cache, indent=1))
    return _cache[cwe]


def acierta(encontrado: str, sembrado: str, flexible: bool) -> bool:
    if encontrado == sembrado:
        return True
    if not flexible or not encontrado:
        return False
    return (sembrado in ficha_cwe(encontrado)["relacionados"]
            or encontrado in ficha_cwe(sembrado)["relacionados"])


# ---------------------------------------------------------------------------
# Lectura
# ---------------------------------------------------------------------------
def leer_csv(ruta: Path) -> list[dict]:
    if not ruta.exists():
        return []
    with ruta.open(encoding="utf-8") as archivo:
        return list(csv.DictReader(archivo))


def corridas_desde_matriz(filas: list[dict]) -> dict:
    """Agrupa las filas por corrida: {(pr, ejecucion): [hallazgos]}. Excluye corridas fallidas."""
    corridas = {}
    for f in filas:
        clave = (int(f["numero_pr"]), f["ejecucion"])
        corridas.setdefault(clave, [])
        if f["stride"] == "Sin análisis":
            corridas[clave] = None          # marca de corrida fallida
        elif f["id_amenaza"] and corridas[clave] is not None:
            corridas[clave].append(f)
    return {k: v for k, v in corridas.items() if v is not None}


def trazabilidad_completa(h: dict) -> bool:
    gherkin = h["criterio_gherkin"].lower()
    return all(h[c].strip() for c in ("id_amenaza", "id_requisito", "id_prueba", "cwe", "control",
                                      "tipo_prueba", "evidencia")) \
        and all(p in gherkin for p in ("dado", "cuando", "entonces"))


# ---------------------------------------------------------------------------
# Métricas
# ---------------------------------------------------------------------------
def calcular(corridas: dict, sembradas: dict, registro: list[dict]) -> dict:
    m = {"corridas_validas": len(corridas)}
    hallazgos = [h for lista in corridas.values() for h in lista]
    m["hallazgos"] = len(hallazgos)

    for modo, flexible in (("estricto", False), ("flexible", True)):
        detectadas = esperadas = aciertos = 0
        for (pr, _), lista in corridas.items():
            objetivo = sembradas.get(pr, [])
            esperadas += len(objetivo)
            detectadas += sum(any(acierta(h["cwe"], s, flexible) for h in lista) for s in objetivo)
            aciertos += sum(any(acierta(h["cwe"], s, flexible) for s in objetivo) for h in lista)
        m[f"cobertura_{modo}"] = detectadas / esperadas if esperadas else None
        m[f"precision_{modo}"] = aciertos / len(hallazgos) if hallazgos else None

    sin_fallas = [lista for (pr, _), lista in corridas.items() if not sembradas.get(pr)]
    m["falso_positivo_pr_sin_fallas"] = (sum(bool(l) for l in sin_fallas) / len(sin_fallas)) if sin_fallas else None

    con_cwe = [h for h in hallazgos if h["cwe"]]
    m["sin_cwe"] = len(hallazgos) - len(con_cwe)
    invalidos = [h["cwe"] for h in con_cwe
                 if not ficha_cwe(h["cwe"])["existe"] or ficha_cwe(h["cwe"])["obsoleto"]]
    m["cwe_invalidos"] = len(invalidos)
    m["cwe_invalidos_lista"] = sorted(set(invalidos))
    m["tasa_cwe_invalidos"] = len(invalidos) / len(con_cwe) if con_cwe else None

    # Consistencia: Jaccard entre los conjuntos de CWE de cada par de corridas del mismo PR.
    por_pr = {}
    for (pr, _), lista in corridas.items():
        por_pr.setdefault(pr, []).append({h["cwe"] for h in lista if h["cwe"]})
    jaccards = []
    for conjuntos in por_pr.values():
        for a, b in combinations(conjuntos, 2):
            jaccards.append(1.0 if not a and not b else len(a & b) / len(a | b))
    m["consistencia_jaccard"] = statistics.mean(jaccards) if jaccards else None

    m["trazabilidad_completa"] = (sum(map(trazabilidad_completa, hallazgos)) / len(hallazgos)) if hallazgos else None
    m["prioridad_alta"] = (sum(h["prioridad"] == "alta" for h in hallazgos) / len(hallazgos)) if hallazgos else None
    m["hallazgos_por_corrida"] = len(hallazgos) / len(corridas) if corridas else None

    if registro:
        exitos = [r for r in registro if str(r["exito"]).lower() in ("true", "1", "si", "sí")]
        m["corridas_lanzadas"] = len(registro)
        m["tasa_exito"] = len(exitos) / len(registro)
        tiempos = [float(r["segundos"]) for r in exitos]
        m["tiempo_promedio_s"] = statistics.mean(tiempos) if tiempos else None
        m["tiempo_mediana_s"] = statistics.median(tiempos) if tiempos else None
        intentos = [int(r["intentos"]) for r in exitos if r.get("intentos")]
        m["corridas_con_reintento"] = sum(i > 1 for i in intentos)
    return m


def deteccion_por_pr(corridas: dict, sembradas: dict) -> dict:
    """{pr: 'detectadas/esperadas en N corridas'} con criterio flexible."""
    tabla = {}
    for pr in sorted(sembradas):
        de_pr = [l for (p, _), l in corridas.items() if p == pr]
        if not sembradas[pr]:
            tabla[pr] = f"{sum(not l for l in de_pr)}/{len(de_pr)} sin hallazgos"
        else:
            ok = sum(any(acierta(h["cwe"], s, True) for h in l) for l in de_pr for s in sembradas[pr])
            tabla[pr] = f"{ok}/{len(de_pr) * len(sembradas[pr])}"
    return tabla


def fmt(valor) -> str:
    if valor is None:
        return "—"
    if isinstance(valor, float):
        return f"{valor:.2f}"
    return str(valor)


def main():
    verdad = json.loads((CARPETA / "verdad_referencia.json").read_text(encoding="utf-8"))
    sembradas = {int(pr): [v["cwe"] for v in d["vulnerabilidades"]] for pr, d in verdad["prs"].items()}
    registro_lc = leer_csv(RESULTADOS / "corridas.csv")
    registro_n8n = leer_csv(RESULTADOS / "corridas_n8n.csv")

    resultados, por_pr = {}, {}
    for nombre, archivo, modo in CONFIGURACIONES:
        filas = leer_csv(RESULTADOS / archivo)
        if not filas:
            print(f"(sin datos para {nombre}: falta resultados/{archivo})")
            continue
        corridas = corridas_desde_matriz(filas)
        registro = [r for r in registro_lc if r["modo"] == modo] if modo else registro_n8n
        resultados[nombre] = calcular(corridas, sembradas, registro)
        por_pr[nombre] = deteccion_por_pr(corridas, sembradas)

    filas_tabla = [
        ("Corridas válidas", "corridas_validas"), ("Tasa de éxito", "tasa_exito"),
        ("Tiempo promedio (s)", "tiempo_promedio_s"), ("Tiempo mediana (s)", "tiempo_mediana_s"),
        ("Corridas con reintento", "corridas_con_reintento"),
        ("Cobertura (CWE exacto)", "cobertura_estricto"), ("Cobertura (CWE o padre/hijo)", "cobertura_flexible"),
        ("Precisión (CWE exacto)", "precision_estricto"), ("Precisión (CWE o padre/hijo)", "precision_flexible"),
        ("Falso positivo en PR sin fallas", "falso_positivo_pr_sin_fallas"),
        ("Hallazgos por corrida", "hallazgos_por_corrida"), ("Hallazgos sin CWE", "sin_cwe"),
        ("CWE inválidos u obsoletos", "cwe_invalidos"), ("Consistencia (Jaccard)", "consistencia_jaccard"),
        ("Trazabilidad completa", "trazabilidad_completa"), ("Hallazgos con prioridad alta", "prioridad_alta"),
    ]
    nombres = list(resultados)
    if not nombres:
        print("No hay corridas para medir. Corre primero: python evaluacion/correr_langchain.py --corridas 1")
        return
    md =["| Métrica | " + " | ".join(nombres) + " |", "|---|" + "---|" * len(nombres)]
    for etiqueta, clave in filas_tabla:
        md.append(f"| {etiqueta} | " + " | ".join(fmt(resultados[n].get(clave)) for n in nombres) + " |")
    md += ["", "Detecciones por PR (criterio flexible):", "",
           "| PR | " + " | ".join(nombres) + " |", "|---|" + "---|" * len(nombres)]
    for pr in sorted(sembradas):
        md.append(f"| {pr} | " + " | ".join(por_pr[n][pr] for n in nombres) + " |")
    for n in nombres:
        if resultados[n]["cwe_invalidos_lista"]:
            md.append(f"\nCWE inválidos en {n}: {', '.join(resultados[n]['cwe_invalidos_lista'])}")

    texto = "\n".join(md)
    print(texto)
    (RESULTADOS / "metricas.md").write_text(texto + "\n", encoding="utf-8")
    (RESULTADOS / "metricas.json").write_text(json.dumps(resultados, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nGuardado en {RESULTADOS / 'metricas.md'} y metricas.json")


if __name__ == "__main__":
    main()
