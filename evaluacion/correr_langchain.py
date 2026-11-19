"""Evaluación de los Niveles 2 y 3: corre cada PR varias veces en cada modo de LangChain.

    langchain  Nivel 2: el agente ReAct decide las amenazas.
    experto    Nivel 3: el modelo extrae hechos y el sistema experto decide.

Uso (en la raíz del repositorio, con GOOGLE_API_KEY definida):
    python evaluacion/correr_langchain.py
    python evaluacion/correr_langchain.py --corridas 5 --pausa 20

Se puede interrumpir con Ctrl+C y volver a lanzar: salta las corridas ya registradas.
No comenta en los PR ni envía Telegram; solo guarda resultados en evaluacion/resultados/.
"""
import argparse
import csv
import functools
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "agente"))

import agente  # noqa: E402
from salidas import armar_matriz, guardar_csv  # noqa: E402

RESULTADOS = RAIZ / "evaluacion" / "resultados"
REGISTRO = RESULTADOS / "corridas.csv"
CAMPOS = ["modo", "numero_pr", "corrida", "ejecucion", "exito", "hallazgos", "intentos", "segundos", "error"]

# El diff de cada PR no cambia entre corridas: se descarga una vez y se reutiliza.
# Así no se agota el cupo de peticiones anónimas a la API de GitHub (60 por hora).
agente.obtener_pr = functools.cache(agente.obtener_pr)


def ya_registradas() -> set:
    if not REGISTRO.exists():
        return set()
    with REGISTRO.open(encoding="utf-8") as archivo:
        return {(f["modo"], int(f["numero_pr"]), int(f["corrida"])) for f in csv.DictReader(archivo)}


def registrar(fila: dict) -> None:
    nuevo = not REGISTRO.exists()
    RESULTADOS.mkdir(parents=True, exist_ok=True)
    with REGISTRO.open("a", newline="", encoding="utf-8") as archivo:
        escritor = csv.DictWriter(archivo, fieldnames=CAMPOS)
        if nuevo:
            escritor.writeheader()
        escritor.writerow(fila)


def main():
    opciones = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    opciones.add_argument("--corridas", type=int, default=5)
    opciones.add_argument("--prs", type=int, nargs="+", default=[1, 2, 3, 4, 5, 6])
    opciones.add_argument("--modos", nargs="+", default=["langchain", "experto"], choices=["langchain", "experto"])
    opciones.add_argument("--pausa", type=int, default=20, help="segundos entre corridas (cupo de Gemini)")
    args = opciones.parse_args()

    llm = agente.crear_llm()
    hechas = ya_registradas()
    pendientes = [(c, pr, m) for c in range(1, args.corridas + 1) for pr in args.prs for m in args.modos
                  if (m, pr, c) not in hechas]
    print(f"{len(pendientes)} corridas pendientes")

    # Los modos se intercalan para que ambos sufran por igual la carga del servicio.
    for i, (corrida, pr, modo) in enumerate(pendientes, start=1):
        ejecucion = f"{modo}-pr{pr}-c{corrida}"
        inicio = time.time()
        fila = {"modo": modo, "numero_pr": pr, "corrida": corrida, "ejecucion": ejecucion,
                "exito": False, "hallazgos": 0, "intentos": "", "error": ""}
        try:
            resultado = agente.analizar_pr(pr, llm=llm, mostrar_traza=False, usar_reglas=(modo == "experto"))
            informe = resultado["informe"]
            fila.update(exito=informe.analisis_realizado, hallazgos=len(informe.hallazgos),
                        intentos=resultado["intentos"])
            guardar_csv(armar_matriz(resultado["pr"], informe, ejecucion), RESULTADOS / f"eval_{modo}.csv")
        except Exception as error:      # se registra y se sigue con la siguiente corrida
            fila["error"] = f"{type(error).__name__}: {error}"[:200]
        fila["segundos"] = round(time.time() - inicio, 1)
        registrar(fila)

        estado = f"{fila['hallazgos']} hallazgo(s)" if fila["exito"] else f"FALLÓ {fila['error'][:60]}"
        print(f"[{i}/{len(pendientes)}] {ejecucion}: {estado} en {fila['segundos']} s")
        if i < len(pendientes):
            time.sleep(args.pausa)


if __name__ == "__main__":
    main()
