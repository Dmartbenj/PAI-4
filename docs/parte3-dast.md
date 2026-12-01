# PAI-4 · Parte 3 — Build de imagen, staging, DAST y quality gate bloqueante

Aplicación bajo prueba: **OWASP Juice Shop** (Node.js + Angular, SQLite interno).
Todo está en el workflow común [`.github/workflows/devsecops.yml`](../.github/workflows/devsecops.yml).

## 1. Visión general

```
push / pull_request (cualquier rama)
        │
   ┌────┴────┐
 sast       sca            (partes 1 y 2, gates en modo aviso)
   └────┬────┘
   build-image             docker build  →  docker save  →  artefacto juice-shop-image
        │
   staging-dast            docker load → red "staging" → Juice Shop → staging-setup.sh → OWASP ZAP
        │                  → artefacto zap-reports (HTML / JSON / XML)
   dast-gate  ◄── ÚNICO GATE BLOQUEANTE (≥1 alerta High ⇒ falla)
        │
   deploy-produccion       solo push a main y solo si dast-gate pasa
   import-defectdojo       if: always()  — recoge reports/zap-report.xml ("ZAP Scan")
```

## 2. Jobs y steps

### `build-image` (needs: sast, sca)
| Step | Qué hace | Por qué |
|---|---|---|
| checkout | descarga el código | — |
| `docker build -t juice-shop:${{ github.sha }}` | construye la imagen con el Dockerfile oficial de Juice Shop | el tag con el SHA del commit identifica sin ambigüedad qué código se prueba |
| `docker save \| gzip` | exporta la imagen a un `.tar.gz` | los jobs se ejecutan en máquinas distintas: hay que transportar la imagen |
| upload-artifact `juice-shop-image` (retention-days: 1) | sube la imagen como artefacto | **se prueba exactamente la imagen construida**, no una reconstrucción; 1 día porque es grande y solo vale para esta ejecución |

### `staging-dast` (needs: build-image)
| Step | Qué hace | Por qué |
|---|---|---|
| download-artifact + `docker load` | recupera la imagen del job anterior | misma imagen, mismo SHA |
| red docker + `docker run` | crea la red `staging` y arranca Juice Shop (alias `juice-shop`, puerto 3000 publicado en localhost) | staging efímero dentro del runner: solo se escanea nuestra propia app; ZAP llega a ella por la red docker |
| `scripts/staging-setup.sh` | ver abajo | dejar la app lista para un escaneo autenticado |
| OWASP ZAP | `ghcr.io/zaproxy/zaproxy:stable` con el plan `zap/plan.yaml` (Automation Framework) | escaneo reproducible y versionado en el repo |
| upload-artifact `zap-reports` (`if: always()`) | sube HTML, JSON y XML | llegan al gate y a DefectDojo aunque algo falle |
| diagnóstico (`if: always()`) | `docker ps -a` + `docker logs` de Juice Shop y ZAP | depuración y evidencia |

**`scripts/staging-setup.sh`** (bash, `set -euo pipefail`, LF forzado por `.gitattributes`):
- **a)** Espera hasta que `/rest/admin/application-version` responda 200 (máx. 60 intentos × 3 s).
- **(previo)** Recorta los espacios del principio y del final de la contraseña. Juice Shop los recorta al registrar pero no al hacer login (ver §8).
- **b)** Registra el usuario de pruebas `dast@juice-sh.op` por `POST /api/Users` y reintenta si la app aún no acepta peticiones. Es el equivalente al `setup.php` de DVWA. La contraseña viene del secreto **`DAST_USER_PASSWORD`**.
- **c)** Login por `POST /rest/user/login` y extracción del **JWT**. Juice Shop no usa token CSRF de formulario, usa un token Bearer. El token se oculta en los logs con `::add-mask::` y se guarda en `$RUNNER_TEMP`, fuera del workspace, para que nunca acabe en un artefacto.
- **d)** Verifica la sesión con `GET /rest/user/whoami`: debe devolver el email del usuario. Es el equivalente a comprobar la redirección a `index.php`.

**Autenticación de ZAP:** el JWT se pasa con las variables de entorno de ZAP `ZAP_AUTH_HEADER_VALUE="Bearer <jwt>"` y `ZAP_AUTH_HEADER_SITE=juice-shop`. ZAP añade la cabecera `Authorization` a **todas** las peticiones a la app (spider, AJAX spider y active scan). Para una API con token es lo más robusto, porque no depende de que ZAP sepa rellenar un formulario ni de detectar el cierre de sesión. No hace falta un equivalente a `DISABLE_AUTHENTICATION` (opción de DVWA).

**`zap/plan.yaml`:**
- **Contexto** limitado a `http://juice-shop:3000.*`.
- **Exclusiones:** `logout`, `change-password` y `reset-password` (romperían la sesión del propio escaneo) y `socket.io` (websocket, solo genera ruido).
- **`requestor`**: siembra endpoints de la API REST (`/rest/products/search?q=`, `/rest/user/login`, `/api/Products`…). Juice Shop es una SPA y el spider clásico no ve la API desde el HTML.
- **spider + spiderAjax** (Firefox headless) para descubrir las rutas de Angular.
- **active scan**, con un máximo de 30 min.
- **Tres informes:** `traditional-html`, `traditional-json` y `traditional-xml`.

### `dast-gate` (needs: staging-dast) — sin `continue-on-error`
Descarga `zap-reports` y ejecuta `python3 scripts/zap-gate.py zap-out/zap-report.json`. El script, en Python estándar:
- Imprime y escribe en el *Job Summary* un resumen por riesgo (High, Medium, Low, Informational).
- Termina con **código 1 si hay ≥ 1 alerta High (riskcode 3)**.
- Ignora las alertas marcadas como falso positivo (confidence 0).
- Es *fail-closed*: si no hay informe, también falla.

## 3. Quality gate

| | |
|---|---|
| Posición | tras el DAST sobre staging, justo antes de `deploy-produccion` |
| Tipo | **bloqueante** (el job falla ⇒ `deploy-produccion` no se ejecuta) |
| Umbral | **≥ 1 alerta High**. ZAP no tiene nivel "Critical"; High es su máximo |
| Por qué es el único bloqueante | SAST y SCA dan muchos hallazgos sin confirmar explotabilidad (código muerto, dependencias no alcanzables), así que bloquear por ellos pararía el pipeline siempre. El DAST ataca la **aplicación desplegada**: una High de ZAP (p. ej. SQL Injection) es una vulnerabilidad explotable de verdad en la imagen que iría a producción. Además es la última barrera antes del despliegue. |

`import-defectdojo` tiene `if: always()`, así que los resultados llegan a DefectDojo **aunque el gate bloquee**.

## 4. Datos para los compañeros

**Diagrama 1.a (pipeline):**

| Etapa | Herramienta | Informe | Gate |
|---|---|---|---|
| Build de imagen | Docker (`docker build` / `save`) | artefacto `juice-shop-image` | — |
| Staging | Docker (red `staging`, contenedor `juice-shop`) | — | — |
| DAST | OWASP ZAP stable (Automation Framework, autenticado con JWT) | `zap-report.html/.json/.xml` (artefacto `zap-reports`) | **Bloqueante, ≥ 1 High** (`dast-gate`) |

**Parte 2 / diagrama 1.b (DefectDojo):**
- Fichero: `zap-report.xml`, en el artefacto **`zap-reports`**. Tras `download-artifact` con `merge-multiple: true` queda en **`reports/zap-report.xml`**.
- Scan type de DefectDojo: **`ZAP Scan`**. Título del test: `DAST ZAP`.
- Reacción de la etapa: si hay ≥ 1 High, `dast-gate` falla, `deploy-produccion` se salta (*skipped*) y `import-defectdojo` se ejecuta igualmente (`if: always()`).
- Cambios en vuestros jobs (solo los `needs`): `import-defectdojo` → `needs: [sast, sca, staging-dast, dast-gate]`; `deploy-produccion` → `needs: [dast-gate]`.

## 5. Evidencias / capturas

| # | Captura | Dónde |
|---|---|---|
| 1 | Grafo del workflow con `dast-gate` en rojo y `deploy-produccion` saltado | Actions → ejecución de `parte3` → vista "Summary" (grafo) |
| 2 | Log de `staging-setup.sh` (pasos a–d en verde, token enmascarado `***`) | job *Staging y DAST* → step *Preparar staging* |
| 3 | Log de ZAP (spider, ajax spider, active scan, informes generados) | job *Staging y DAST* → step *DAST autenticado con OWASP ZAP* |
| 4 | Salida del gate con el resumen por riesgo y el `::error` | job *Quality gate DAST* → step *Evaluar el quality gate* |
| 5 | Job Summary con la tabla del gate | ejecución → Summary (abajo) |
| 6 | Artefactos `juice-shop-image` y `zap-reports` | ejecución → Summary → *Artifacts* |
| 7 | Informe HTML de ZAP abierto con las alertas High | descargar `zap-reports` → `zap-report.html` |
| 8 | `docker ps -a` / logs | job *Staging y DAST* → step *Diagnóstico de contenedores* |
| 9 | Test "DAST ZAP" en DefectDojo con los hallazgos importados | DefectDojo → OWASP Juice Shop → CI/CD Pipeline |
| 10 | Secretos (solo nombres) `DAST_USER_PASSWORD`, `DEFECTDOJO_*` | Settings → Secrets and variables → Actions |

## 6. Justificación de ZAP frente a alternativas

| | OWASP ZAP | Wapiti | Burp Suite Community |
|---|---|---|---|
| Licencia | Open source (Apache 2) | Open source (GPL) | Gratuita, pero **sin scanner activo** (solo Pro) |
| CI/CD | Imagen Docker oficial y Automation Framework (plan YAML versionado) | CLI, menos opciones de configuración | Pensado para uso manual; sin modo headless útil en Community |
| SPA / API | AJAX spider con navegador headless, `requestor` para endpoints de API | Sin navegador; peor cobertura en Angular | — |
| Autenticación | cabecera por variables de entorno, contextos y usuarios | básica | manual |
| Informes | HTML, JSON y XML; **parser nativo "ZAP Scan" en DefectDojo** | JSON/HTML (DefectDojo lo soporta) | — |

## 7. Vulnerabilidades detectadas por ZAP

Ejecución de referencia, con el gate bloqueando: [run 46771065144](https://github.com/Dmartbenj/PAI-4/actions/runs/46771065144) (rama `parte3`, commit `359e6af`).

Salida del gate:
```
Resumen de alertas de ZAP por nivel de riesgo:
  High             1 tipos     2 instancias
  Medium           2 tipos    10 instancias
  Low              3 tipos    12 instancias
  Informational    3 tipos     9 instancias

Alertas que bloquean (riesgo >= High):
  - [High] SQL Injection  ->  http://juice-shop:3000/rest/products/search?q=%27%28
::error::1 tipo(s) de alerta High. Se bloquea el despliegue a producción.
```

| Alerta | Riesgo | CWE | Instancias | URL (ejemplos) |
|---|---|---|---|---|
| **SQL Injection** | **High** | 89 | 2 | `/rest/products/search?q='(` · `/rest/user/login` (POST) |
| Content Security Policy (CSP) Header Not Set | Medium | 693 | 5 | `/`, `/api` |
| Cross-Domain Misconfiguration (CORS `*`) | Medium | 264 | 5 | `/`, `/api/Feedbacks`, `/rest/products/search` |
| Application Error Disclosure | Low | 550 | 6 | `/api`, `/rest`, `/rest/basket` |
| Private IP Disclosure | Low | 497 | 1 | `/rest/admin/application-configuration` |
| Timestamp Disclosure - Unix | Low | 497 | 5 | `/api/Products`, `/rest/admin/application-configuration` |
| Authentication Request Identified | Informational | — | 1 | `/rest/user/login` |
| Modern Web Application | Informational | — | 5 | `/` |
| User Agent Fuzzer | Informational | — | 3 | `/api/Products` |

Las dos instancias de SQL Injection están en endpoints de la API que el plan "siembra" con el job `requestor`. Al ser una SPA en Angular, el spider clásico no las descubre desde el HTML. Ambas son vulnerabilidades reales de Juice Shop: la búsqueda y el login construyen la consulta SQL concatenando la entrada del usuario (`routes/search.ts`, `routes/login.ts`).

## 8. Problemas encontrados durante la integración (y cómo se resolvieron)

| Síntoma | Causa | Solución |
|---|---|---|
| GitHub rechazaba el workflow entero sin lanzar ningún job | `${{ runner.temp }}` usado en el `env:` **del job**, donde el contexto `runner` no existe | se movió `TOKEN_FILE` al `env:` de los steps; detectado con `actionlint` |
| "Preparar staging" fallaba en 0 s | faltaba el secreto `DAST_USER_PASSWORD` | se creó el secreto en el repositorio |
| Login con HTTP 401 aunque el registro devolvía 201 | Juice Shop hace `trim()` de la contraseña al **registrar** (`server.ts`, `POST /api/Users`) pero no al **hacer login**, y el secreto se pegó con un salto de línea final | `staging-setup.sh` recorta los espacios y saltos de línea de los extremos (y avisa); además muestra el código HTTP y la respuesta cuando algo falla |

**Estado de `import-defectdojo` (parte 2):** en estas ejecuciones falla primero con `HTTP 530` de Cloudflare y después con `exit 6` de curl (no resuelve el host): la URL del túnel en el secreto `DEFECTDOJO_URL` había caducado. No depende de la parte 3. El `zap-report.xml` sí llega a `reports/` (step "Informes recibidos").
