#!/usr/bin/env python3
"""PAI-4 · Parte 3 · Quality gate BLOQUEANTE del DAST (OWASP ZAP).

Lee el informe JSON de ZAP (plantilla "traditional-json"), imprime un resumen
por nivel de riesgo y termina con código 1 si hay al menos una alerta High
(riskcode 3). ZAP no tiene nivel "Critical": High es el máximo.

Se ignoran las alertas marcadas como falso positivo (confidence 0).

Uso: python3 scripts/zap-gate.py <zap-report.json> [umbral_riskcode]
"""
import json
import os
import sys

RISK_NAMES = {3: "High", 2: "Medium", 1: "Low", 0: "Informational"}


def load_alerts(path):
    with open(path, encoding="utf-8") as f:
        report = json.load(f)
    alerts = []
    for site in report.get("site", []):
        for a in site.get("alerts", []):
            if str(a.get("confidence", "")) == "0":  # falso positivo
                continue
            alerts.append(a)
    return alerts


def main():
    if len(sys.argv) < 2:
        print("Uso: zap-gate.py <zap-report.json> [umbral_riskcode]", file=sys.stderr)
        return 2
    path = sys.argv[1]
    threshold = int(sys.argv[2]) if len(sys.argv) > 2 else 3  # 3 = High

    try:
        alerts = load_alerts(path)
    except (OSError, ValueError) as e:
        # Sin informe no se puede garantizar nada: el gate falla (fail-closed)
        print(f"::error title=Quality gate DAST::No se pudo leer {path}: {e}")
        return 1

    by_risk = {r: [] for r in RISK_NAMES}
    for a in alerts:
        by_risk.setdefault(int(a.get("riskcode", 0)), []).append(a)

    lines = ["## Quality gate DAST (OWASP ZAP)", "",
             "| Riesgo | Tipos de alerta | Instancias |", "|---|---|---|"]
    print("Resumen de alertas de ZAP por nivel de riesgo:")
    for r in sorted(RISK_NAMES, reverse=True):
        n_types = len(by_risk[r])
        n_inst = sum(int(a.get("count", len(a.get("instances", [])))) for a in by_risk[r])
        print(f"  {RISK_NAMES[r]:<14} {n_types:>3} tipos  {n_inst:>4} instancias")
        lines.append(f"| {RISK_NAMES[r]} | {n_types} | {n_inst} |")

    blocking = [a for r, lst in by_risk.items() if r >= threshold for a in lst]
    if blocking:
        print(f"\nAlertas que bloquean (riesgo >= {RISK_NAMES.get(threshold, threshold)}):")
        lines += ["", "### Alertas bloqueantes", "", "| Alerta | Riesgo | URL de ejemplo |", "|---|---|---|"]
        for a in blocking:
            uri = (a.get("instances") or [{}])[0].get("uri", "-")
            name = a.get("name") or a.get("alert")
            print(f"  - [{RISK_NAMES[int(a['riskcode'])]}] {name}  ->  {uri}")
            lines.append(f"| {name} | {RISK_NAMES[int(a['riskcode'])]} | {uri} |")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    if blocking:
        print(f"::error title=Quality gate DAST::{len(blocking)} tipo(s) de alerta High. "
              "Se bloquea el despliegue a producción.")
        return 1
    print("Quality gate DAST superado: 0 alertas High.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
