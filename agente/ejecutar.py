"""Punto de entrada: analiza un PR y entrega las salidas. Es lo que corre el pipeline.

Uso (en la raíz del repositorio, con GOOGLE_API_KEY definida):
    python agente/ejecutar.py 2
    python agente/ejecutar.py 2 --reglas
    python agente/ejecutar.py 2 --reglas --comentar --telegram

--reglas    Nivel 3: el sistema experto decide las amenazas (sin esta opción decide el agente).

--comentar  publica el reporte en el PR (requiere GITHUB_TOKEN con permiso de escritura).
--telegram  avisa si hay prioridad alta (requiere TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID).
"""
import argparse
import os
import sys
from datetime import datetime
from pathlib import Path

from agente import analizar_pr
from salidas import armar_comentario, armar_matriz, avisar_telegram, comentar_pr, guardar_csv

RESULTADOS = Path(__file__).parent.parent / "evaluacion" / "resultados"


def main():
    opciones = argparse.ArgumentParser(description="Revisión de seguridad de un pull request")
    opciones.add_argument("pr", type=int, help="número del pull request")
    opciones.add_argument("--reglas", action="store_true", help="usar el sistema experto (Nivel 3)")
    opciones.add_argument("--comentar", action="store_true", help="publicar el reporte en el PR")
    opciones.add_argument("--telegram", action="store_true", help="avisar por Telegram si hay prioridad alta")
    args = opciones.parse_args()

    modo = "LangChain + sistema experto" if args.reglas else "agente LangChain"
    ruta_csv = RESULTADOS / ("matriz_experto.csv" if args.reglas else "matriz_langchain.csv")

    resultado = analizar_pr(args.pr, usar_reglas=args.reglas)
    pr = resultado["pr"]

    # En GitHub Actions se usa el número de la corrida; en local, la fecha y hora.
    ejecucion = os.environ.get("GITHUB_RUN_ID") or datetime.now().strftime("local-%Y%m%d-%H%M%S")
    filas = armar_matriz(pr, resultado["informe"], ejecucion)

    guardar_csv(filas, ruta_csv)
    print("=" * 70)
    analizado = resultado["informe"].analisis_realizado
    print(f"PR #{pr['numero_pr']}: "
          + (f"{len(resultado['informe'].hallazgos)} hallazgo(s)" if analizado else "SIN ANÁLISIS")
          + f" en {resultado['segundos']} s ({resultado['intentos']} intento(s))")
    print(f"Matriz guardada en {ruta_csv}")

    # Con reglas, el reporte incluye la traza de inferencia: por qué se concluyó cada cosa.
    detalle = ""
    if resultado.get("inferencia"):
        from experto import explicar
        detalle = explicar(resultado["inferencia"])
    comentario = armar_comentario(pr, filas, resultado["segundos"], modo, detalle)
    if args.comentar:
        print("Comentario publicado:", comentar_pr(pr["numero_pr"], comentario))
    else:
        print(comentario)

    if args.telegram:
        print("Alerta por Telegram:", "enviada" if avisar_telegram(pr, filas, modo) else "no aplica (sin prioridad alta)")

    # Si no hubo análisis, el pipeline debe quedar en rojo: el PR no fue revisado.
    if not analizado:
        sys.exit(1)


if __name__ == "__main__":
    main()
