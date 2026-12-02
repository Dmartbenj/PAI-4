#!/usr/bin/env bash
# =============================================================================
# PAI-4 · Parte 3 · Preparación del entorno de staging (OWASP Juice Shop)
#
# Deja la aplicación de staging lista para un escaneo DAST autenticado:
#   a) espera a que la aplicación responda (con un máximo de intentos)
#   b) registra el usuario de pruebas del DAST (reintenta si la app aún arranca)
#   c) hace login por la API REST y extrae el token JWT de sesión
#   d) verifica que el token es válido consultando /rest/user/whoami
#
# Variables de entorno:
#   BASE_URL            URL de la app vista desde el runner (def. http://localhost:3000)
#   DAST_USER_EMAIL     email del usuario de pruebas            (obligatoria)
#   DAST_USER_PASSWORD  contraseña, viene de un secreto de GitHub (obligatoria)
#   TOKEN_FILE          fichero donde se guarda el JWT (def. ./zap-token.txt)
# =============================================================================
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:3000}"
TOKEN_FILE="${TOKEN_FILE:-zap-token.txt}"
MAX_TRIES="${MAX_TRIES:-60}"
SLEEP_SECS="${SLEEP_SECS:-3}"

: "${DAST_USER_EMAIL:?Falta DAST_USER_EMAIL}"
: "${DAST_USER_PASSWORD:?Falta DAST_USER_PASSWORD (crea el secreto en el repositorio)}"

log() { echo "[staging-setup] $*"; }

# Juice Shop aplica trim() a la contraseña al REGISTRAR, pero no al hacer LOGIN
# (server.ts, POST /api/Users). Si el secreto lleva espacios o un salto de línea
# al final (típico al copiarlo y pegarlo), el login fallaría con 401. Se recorta aquí.
_pw="$DAST_USER_PASSWORD"
_pw="${_pw#"${_pw%%[![:space:]]*}"}"
_pw="${_pw%"${_pw##*[![:space:]]}"}"
if [ "$_pw" != "$DAST_USER_PASSWORD" ]; then
  log "AVISO: el secreto DAST_USER_PASSWORD tenía espacios/saltos de línea al principio o al final; se recortan."
fi
DAST_USER_PASSWORD="$_pw"
unset _pw

# --- a) Esperar a que la aplicación responda ---------------------------------
log "a) Esperando a que ${BASE_URL} responda (máx. ${MAX_TRIES} intentos)..."
for i in $(seq 1 "$MAX_TRIES"); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "${BASE_URL}/rest/admin/application-version" || true)
  if [ "$code" = "200" ]; then
    log "   La aplicación responde (intento ${i})."
    break
  fi
  if [ "$i" -eq "$MAX_TRIES" ]; then
    log "ERROR: la aplicación no respondió tras ${MAX_TRIES} intentos (último código: ${code})."
    exit 1
  fi
  sleep "$SLEEP_SECS"
done

# --- b) Registrar el usuario de pruebas --------------------------------------
# Equivalente al setup.php de DVWA: deja la app preparada para autenticarse.
# Se construye el JSON con jq para escapar bien la contraseña.
log "b) Registrando el usuario de pruebas ${DAST_USER_EMAIL}..."
register_body=$(jq -n --arg e "$DAST_USER_EMAIL" --arg p "$DAST_USER_PASSWORD" \
  '{email:$e, password:$p, passwordRepeat:$p,
    securityQuestion:{id:1}, securityAnswer:"dast"}')
for i in $(seq 1 5); do
  code=$(curl -s -o register.out -w '%{http_code}' -X POST "${BASE_URL}/api/Users" \
    -H 'Content-Type: application/json' -d "$register_body" || true)
  if [ "$code" = "201" ]; then
    log "   Usuario creado."
    break
  elif grep -qi 'unique' register.out 2>/dev/null; then
    log "   El usuario ya existía; se reutiliza."
    break
  fi
  if [ "$i" -eq 5 ]; then
    log "ERROR: no se pudo registrar el usuario (HTTP ${code})."
    cat register.out || true
    exit 1
  fi
  log "   Registro fallido (HTTP ${code}); reintentando..."
  sleep "$SLEEP_SECS"
done
rm -f register.out

# --- c) Login y extracción del JWT --------------------------------------------
log "c) Haciendo login por la API REST..."
login_body=$(jq -n --arg e "$DAST_USER_EMAIL" --arg p "$DAST_USER_PASSWORD" '{email:$e, password:$p}')
token=""
for i in $(seq 1 5); do
  code=$(curl -s -o login.out -w '%{http_code}' -X POST "${BASE_URL}/rest/user/login" \
    -H 'Content-Type: application/json' -d "$login_body" || true)
  # jq no debe tumbar el script si la respuesta no es JSON (p. ej. texto en un 401)
  token=$(jq -r '.authentication.token // empty' login.out 2>/dev/null || true)
  if [ "$code" = "200" ] && [ -n "$token" ]; then break; fi
  log "   Login fallido (HTTP ${code}): $(head -c 300 login.out 2>/dev/null)"
  token=""
  sleep "$SLEEP_SECS"
done
rm -f login.out
if [ -z "$token" ]; then
  log "ERROR: el login no devolvió token tras 5 intentos."
  exit 1
fi
# Ocultar el token en los logs de GitHub Actions
if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::add-mask::${token}"; fi
log "   Token JWT obtenido (${#token} caracteres)."

# --- d) Verificar que la sesión funciona --------------------------------------
log "d) Verificando la sesión con /rest/user/whoami..."
code=$(curl -s -o whoami.out -w '%{http_code}' "${BASE_URL}/rest/user/whoami" \
  -H "Authorization: Bearer ${token}" -H "Cookie: token=${token}" || true)
whoami_email=$(jq -r '.user.email // empty' whoami.out 2>/dev/null || true)
if [ "$whoami_email" != "$DAST_USER_EMAIL" ]; then
  log "ERROR: el token no es válido (HTTP ${code}): $(head -c 300 whoami.out 2>/dev/null)"
  exit 1
fi
rm -f whoami.out
log "   Sesión válida como ${whoami_email}."

printf '%s' "$token" > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"
log "Staging listo. Token guardado en ${TOKEN_FILE}."
