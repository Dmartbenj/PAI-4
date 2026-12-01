#!/usr/bin/env bash
# ---------------------------------------------------------------------
# Envía un informe de seguridad a DefectDojo por su API v2.
# Uso:  defectdojo_import.sh "<scan_type>" <fichero> "<titulo_del_test>"
#
# Variables de entorno (vienen de los secretos de GitHub):
#   DD_URL         URL pública de DefectDojo (túnel de Cloudflare)
#   DD_TOKEN       clave de la API v2
#   DD_PRODUCT     producto/activo (por defecto OWASP Juice Shop)
#   DD_ENGAGEMENT  compromiso (por defecto "CI/CD Pipeline")
#
# Usa /reimport-scan/: si ya existe un test con ese tipo y título en el
# compromiso, lo ACTUALIZA (deduplica, reabre o cierra hallazgos) en vez
# de crear un test nuevo en cada ejecución del pipeline.
# ---------------------------------------------------------------------
set -euo pipefail

SCAN_TYPE="$1"
FILE="$2"
TITLE="$3"

: "${DD_URL:?Falta el secreto DEFECTDOJO_URL}"
: "${DD_TOKEN:?Falta el secreto DEFECTDOJO_TOKEN}"
PRODUCT="${DD_PRODUCT:-OWASP Juice Shop}"
ENGAGEMENT="${DD_ENGAGEMENT:-CI/CD Pipeline}"

# Si una herramienta no generó informe (p. ej. su job falló antes), se avisa y se sigue.
if [ ! -s "$FILE" ]; then
  echo "::warning::No se encontró el informe $FILE ($SCAN_TYPE); se omite."
  exit 0
fi

echo "Enviando $FILE como '$SCAN_TYPE' -> test '$TITLE'"

HTTP_CODE=$(curl -sS -o dd_response.json -w '%{http_code}' \
  -X POST "${DD_URL%/}/api/v2/reimport-scan/" \
  -H "Authorization: Token ${DD_TOKEN}" \
  -F "scan_type=${SCAN_TYPE}" \
  -F "file=@${FILE}" \
  -F "product_name=${PRODUCT}" \
  -F "engagement_name=${ENGAGEMENT}" \
  -F "test_title=${TITLE}" \
  -F "auto_create_context=true" \
  -F "deduplication_on_engagement=true" \
  -F "close_old_findings=true" \
  -F "active=true" \
  -F "verified=false" \
  -F "minimum_severity=Info" \
  -F "build_id=${GITHUB_RUN_NUMBER:-local}" \
  -F "commit_hash=${GITHUB_SHA:-local}" \
  -F "branch_tag=${GITHUB_REF_NAME:-local}")

if [[ "$HTTP_CODE" =~ ^2 ]]; then
  # Resumen sin datos sensibles: id del test y estadísticas
  python3 - <<'EOF'
import json
d = json.load(open("dd_response.json"))
print(f"  OK -> test_id={d.get('test_id', d.get('test'))}")
stats = d.get("statistics", {}).get("delta", {})
for k in ("created", "closed", "reactivated", "untouched"):
    if k in stats:
        print(f"  {k}: {stats[k].get('total', stats[k])}")
EOF
else
  echo "::error::DefectDojo respondió HTTP $HTTP_CODE al importar $FILE"
  head -c 800 dd_response.json; echo
  exit 1
fi
