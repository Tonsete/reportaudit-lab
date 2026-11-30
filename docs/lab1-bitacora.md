# Laboratorio 1: bitácora de auditoría de la cadena de suministro

- Autor: Antonio García Gallego
- Repositorio: https://github.com/Tonsete/reportaudit-lab
- Compañero revisor: Marcos García Arroyo ([@marcosgaarciiia](https://github.com/marcosgaarciiia))
- SonarQube Cloud: organización `tonsete`, proyecto `Tonsete_reportaudit-lab`
- Entorno: macOS en Apple Silicon (arm64) con la Terminal de macOS en lugar de WSL2/Ubuntu, Python 3.12.16 en el venv del proyecto, Git 2.56.0 y GitHub CLI 2.103.3. Los comandos de la guía son los mismos; donde algo cambia por ser Mac lo digo en su parte.
- Versión de la guía: v1.3. El laboratorio lo empecé en septiembre con una versión anterior y en noviembre lo puse al día con la v1.3 (PRs #30 a #35 y este de documentación).

> La bitácora la fui rellenando según avanzaba. En noviembre la reorganicé con las letras de la guía v1.3 (C = auditoría manual, H = Semgrep, K = SBOM, etc.).

---

## Parte C. Auditoría manual (antes de usar ninguna herramienta)

Leí primero `app/servicio.py` para ver por dónde entra el dato y luego seguí cada dato en `app/reporte_auditoria.py` hasta dónde acaba. Lo pienso como *source* → *sink*: agua sin filtrar que llega hasta la tubería. Las líneas son las del commit de importación `dae7e25`.

| # | Función | Línea | Qué sospecho | Dato de entrada (*source*) | Destino peligroso (*sink*) |
|---|---|---|---|---|---|
| H1 | `buscar_reportes_cliente` | 41-42 | Inyección SQL (CWE-89): pega el nombre con `+` dentro de la SQL | `request.args.get("cliente")` en `servicio.py:41` | `cursor.execute(query)` en `reporte_auditoria.py:42` |
| H2 | `convertir_a_pdf` | 50-51 | Inyección de comandos (CWE-78): monta `"wkhtmltopdf " + nombre` y lo manda a `os.system` | `request.args.get("archivo")` en `servicio.py:53` | `os.system(comando)` en `reporte_auditoria.py:51` |
| H3 | `cargar_configuracion` | 33 | Deserialización insegura (CWE-502): `yaml.load` con el `Loader` completo | el fichero `app/config.yaml` (no viene de la URL, viene de quien pueda escribir ese fichero) | `yaml.load(f, Loader=yaml.Loader)` |
| H4 | `hash_password_legacy` | 57 | Hash débil (CWE-327/916): MD5 de una vuelta y sin sal | la contraseña que recibe la función | `hashlib.md5(...).hexdigest()` |
| H5 | `NOTIFICATION_API_KEY` | 21 | Clave de API escrita en el código (CWE-798) | no aplica | constante en el código, y además se imprime en `notificar_cliente` (línea 62) |
| H6 | `SMTP_PASSWORD` | 22 | Contraseña SMTP escrita en el código (CWE-798) | no aplica | constante en el código |

Impacto en el negocio, si esto fuera un servicio real:

- H1: cualquiera que llegue al servicio puede leer los reportes de auditoría de todos los clientes con algo tipo `acme_corp' OR '1'='1`. Es información confidencial de clientes: problema contractual y de RGPD.
- H2: con un `;` o un `&` en el nombre del archivo la shell ejecuta lo que quieran con los permisos del servicio: se llevan `reportes.db`, la configuración y las credenciales, y entran al resto de la red. Es el peor de los seis.
- H3: un `config.yaml` manipulado (por ejemplo con `!!python/object/apply:os.system`) ejecuta código al arrancar. No entra por la URL, pero sí por un despliegue o una copia de configuración alterada.
- H4: si se filtra la tabla de hashes, MD5 sin sal se rompe en nada con tablas rainbow o GPU, y dos contraseñas iguales dan el mismo hash.
- H5: la clave está en el repo y en el historial: cualquiera que clone el proyecto puede mandar notificaciones como si fuera ReportAudit. Hay que rotarla.
- H6: lo mismo con el correo: pueden mandar o leer correo como ReportAudit. Rotarla y sacarla a una variable de entorno.

El síntoma que lo confirma: pedí `http://127.0.0.1:8087/reportes?cliente=o'brien_ltd` y me devolvió un 500 con `sqlite3.OperationalError: near "brien_ltd": syntax error`. El dato y la orden SQL van mezclados.

> Los valores de las dos credenciales no los copio aquí: la bitácora es pública. Gitleaks los localiza en el historial (Parte O).

---

## Matriz de detección

✓ = lo detectó (con la regla), ✗ = no lo detectó, n/a = la herramienta no mira ese tipo de problema.

| Hallazgo | Manual (C) | SonarQube for IDE sin conexión (E) | SonarQube for IDE en Connected Mode (F.4) | SonarQube Cloud (G) | CodeQL (G) | Semgrep (H) | Trivy (L) | Gitleaks (O) |
|---|---|---|---|---|---|---|---|---|
| H1 Inyección SQL | ✓ por el apóstrofo | ✗ | sin dato | sin dato | ✓ `py/sql-injection` (alerta #2, línea 42) | ✗ con `p/python` no la ve: la query se monta en una variable antes del `execute` | n/a | n/a |
| H2 Inyección de comandos | ✓ `os.system` con `+` | ✗ | sin dato | sin dato | ✓ `py/command-line-injection` (alerta #3, línea 51) | ✗ no la marca con `p/python` + `p/secrets` | n/a | n/a |
| H3 YAML inseguro | ✓ `yaml.load` con `Loader` | ✗ | sin dato | sin dato | ✗ el fichero no es un dato de usuario para su análisis de flujo | ✓ `avoid-pyyaml-load` (línea 33) | n/a | n/a |
| H4 Hash MD5 | ✓ `hashlib.md5` sin sal | ✓ `python:S4790` (línea 57) | sin dato | sin dato | ✓ `py/weak-sensitive-data-hashing` (alerta #4, línea 57) | ✓ `insecure-hash-algorithm-md5` y `md5-used-as-password` (línea 57: dos reglas, un fallo) | n/a | n/a |
| H5 Clave de API en el código | ✓ línea 21 | ✗ | sin dato | sin dato | ~ no ve la clave escrita, pero sí que se imprime: `py/clear-text-logging-sensitive-data` (alertas #1 y #5) | ✗ `p/secrets` no la canta: es genérica, no tiene formato de proveedor | ✗ | ✓ `generic-api-key` y mi regla `reportaudit-notification-api-key` |
| H6 Contraseña SMTP en el código | ✓ línea 22 | ✓ `python:S2068` (línea 22) | sin dato | sin dato | ✗ | ✗ igual que H5 | ✗ | ✓ solo con mi regla `reportaudit-smtp-password` |

Sobre las columnas de SonarQube: la columna "sin conexión" sale de abrir en VS Code la versión original de `app/reporte_auditoria.py` (commit `dae7e25`) fuera de la carpeta vinculada. Solo marcó la contraseña SMTP (S2068) y el MD5 (S4790); la inyección SQL y la de comandos necesitan el análisis de flujo, que sin conexión no se ejecuta. En septiembre no apunté qué marcaron el Connected Mode y SonarQube Cloud, y hoy no se puede reconstruir: la carpeta vinculada ya tiene el código corregido y SonarQube Cloud no guarda el detalle de los issues cerrados. Del primer análisis de SonarQube Cloud (28-09) solo queda el total, 6 vulnerabilidades, en la gráfica de actividad del proyecto.

Ninguna herramienta lo pilla todo sola. CodeQL ve muy bien el flujo de datos (H1, H2) pero no el YAML, porque el fichero no viene del usuario. Semgrep ve patrones peligrosos (H3, H4) pero no sigue el dato. Los secretos sin formato de proveedor se le escapan a Semgrep y a Trivy, y solo Gitleaks con una regla propia ve el SMTP. Yo a mano los vi todos porque seguí el dato, pero no sé de CVEs; y las herramientas de SCA no miran mi código.

---

## Parte K. SBOM: el iceberg medido

Generé el SBOM con Syft 1.52.0 (instalado con SHA-256 verificado) sobre el commit de importación `dae7e25`: `docs/evidencias/sbom.cyclonedx.json`. El «después» sobre el `main` actual está en `docs/evidencias/sbom-despues.cyclonedx.json`.

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2: `flask` y `pyyaml` (`# via -r requirements.in`) |
| Componentes Python en el SBOM | 9 (`flask`, `werkzeug`, `jinja2`, `itsdangerous`, `click`, `blinker`, `markupsafe`, `pyyaml` y `colorama`, que solo se instala en Windows). O sea, 2 que elegí yo y 7 que vienen detrás: el iceberg es 3,5 veces la punta |
| Otros componentes que aparecen y de dónde salen | En el «antes» ninguno: en `dae7e25` todavía no había workflows. En el «después» salen 12 componentes `github-action` (checkout, setup-python, codeql-action, sonarqube-scan-action, gitleaks-action, sbom-action, attest, scorecard-action…): Syft lee los workflows de `.github/workflows/`. También son dependencias de terceros: código ajeno que se ejecuta con permisos sobre mi repo |
| Formato y versión del SBOM | CycloneDX (`bomFormat`), `specVersion` 1.7 |

---

## Parte K. Triage de vulnerabilidades (Grype)

`docs/evidencias/grype-antes.txt`: 13 vulnerabilidades (1 High, 11 Medium, 1 Low), todas con versión corregida. Una fila por vulnerabilidad:

| Paquete | Versión | Directa / transitiva | GHSA / CVE | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | transitiva (`# via flask`) | GHSA-2g68-c3qc-8985 / CVE-2024-34069 | High | 3.0.3 | No: es el depurador interactivo y `servicio.py` arranca con `debug=False` (última línea) | Actualizar + VEX `not_affected` |
| werkzeug | 3.0.1 | transitiva | GHSA-q34m-jh98-gwm2 / CVE-2024-49767 | Medium | 3.0.6 | No: es el parser de `multipart/form-data` y ReportAudit solo tiene endpoints GET que leen `request.args` | Actualizar |
| werkzeug | 3.0.1 | transitiva | GHSA-f9vj-2wh5-fj8j / CVE-2024-49766 | Medium | 3.0.6 | No: `safe_join` con rutas UNC en Windows; no usamos `safe_join` ni servimos ficheros, y no corre en Windows | Actualizar |
| werkzeug | 3.0.1 | transitiva | GHSA-hgf8-39gv-g3f2 / CVE-2025-66221 | Medium | 3.1.4 | No: nombres de dispositivo de Windows en `safe_join`; mismo motivo | Actualizar |
| werkzeug | 3.0.1 | transitiva | GHSA-87hc-h4r5-73f7 / CVE-2026-21860 | Medium | 3.1.5 | No: variante de lo anterior en `safe_join` | Actualizar |
| werkzeug | 3.0.1 | transitiva | GHSA-29vq-49wr-vm6x / CVE-2026-27199 | Medium | 3.1.6 | No: variante de lo anterior en `safe_join` | Actualizar |
| werkzeug | 3.0.1 | transitiva | GHSA-g6x2-hccm-hh4m / CVE-2026-102598 | Medium | 3.1.9 | No: DoS en `safe_join` con rutas especiales de Windows | Actualizar |
| jinja2 | 3.1.2 | transitiva (`# via flask`) | GHSA-h5c8-rqwp-cp95 / CVE-2024-22195 | Medium | 3.1.3 | No: filtro `xmlattr` de plantillas; ReportAudit no renderiza plantillas, responde con `jsonify` | Actualizar |
| jinja2 | 3.1.2 | transitiva | GHSA-h75v-3vvj-5mfj / CVE-2024-34064 | Medium | 3.1.4 | No: también `xmlattr`; no hay plantillas | Actualizar |
| jinja2 | 3.1.2 | transitiva | GHSA-q2x7-8rv6-6q7h / CVE-2024-56201 | Medium | 3.1.5 | No: escape del sandbox con nombres de fichero de plantilla; no usamos el sandbox | Actualizar |
| jinja2 | 3.1.2 | transitiva | GHSA-gmj6-6f8f-6699 / CVE-2024-56326 | Medium | 3.1.5 | No: escape del sandbox vía `format`; no usamos el sandbox | Actualizar |
| jinja2 | 3.1.2 | transitiva | GHSA-cpwx-vrp4-4pq7 / CVE-2025-27516 | Medium | 3.1.6 | No: escape del sandbox con el filtro `attr`; no usamos el sandbox | Actualizar |
| flask | 3.0.0 | directa (`# via -r requirements.in`) | GHSA-68rp-wp8r-4726 / CVE-2026-27205 | Low | 3.1.3 | No: caché de datos de sesión; ReportAudit no usa `session` | Actualizar |

En septiembre puse que el depurador de Werkzeug y el sandbox de Jinja nos afectaban. Al leer los avisos y buscar en `app/` vi que no: el servicio arranca con `debug=False` y no hay ni una plantilla (`servicio.py` solo usa `jsonify`). Aun así lo actualicé todo: costaba poco, y algo que hoy no se puede explotar puede pasar a serlo en cuanto cambie el código.

Dependabot, en cambio, no llegó a abrir ninguna alerta de pip. Las dependencias las actualicé a mano en el PR #4 el mismo día que activé Dependabot (29-09), así que cuando hizo su primer análisis `requirements.txt` ya estaba limpio. Grype sí lista las 13 porque lo pasé sobre el SBOM del commit de importación. Lo que sí hizo Dependabot fueron los PRs de las actions (#2, #3, #27 y #29). Lo correcto según la guía era dejar que Dependabot abriera el PR agrupado de pip; lo documento aquí porque el PR #4 es anterior a la plantilla y mezcla código y dependencias.

El VEX está en [`docs/evidencias/reportaudit.openvex.json`](evidencias/reportaudit.openvex.json): un statement `not_affected` para CVE-2024-34069 en `pkg:pypi/werkzeug@3.0.1`, con justificación `vulnerable_code_not_in_execute_path`: el ataque necesita el depurador de Werkzeug activo y `servicio.py` lo arranca siempre con `debug=False`. Validado con `python -m json.tool`.

---

## Parte L. Trivy: dependencias y secretos

`docs/evidencias/trivy-antes.txt` sobre `dae7e25`: las mismas 13 vulnerabilidades que Grype (mismos paquetes y mismas versiones corregidas). En secretos, nada: no aparece ninguna fila de secretos aunque las dos credenciales están en `app/reporte_auditoria.py`. Trivy busca formatos de proveedores conocidos (AWS, GitHub, Slack…) y las de ReportAudit no siguen ninguno, así que un resultado limpio no garantiza que no haya secretos.

---

## Partes M y N. Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 (YAML + 2 reglas de MD5) | 0: `pre-commit run --all-files` en Passed |
| Alertas abiertas de CodeQL | 5 (SQLi, inyección de comandos, MD5 y 2 de log de datos sensibles) | 0: las 5 están en *Closed as fixed* |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 (primer análisis, 28-09) | 0 abiertas y 1 aceptada: `python:S4502` (CSRF) en `servicio.py:25`, que explico abajo |
| Security Hotspots por revisar en SonarQube Cloud | 0 | 0 (100 % revisados) |
| Vulnerabilidades de Grype sobre el SBOM | 13 (`grype-antes.txt`) | 0 (`grype-despues.txt`) |
| Vulnerabilidades de Trivy | 13 (`trivy-antes.txt`) | 0 (`trivy-despues.txt`) |
| Alertas abiertas de Dependabot | 0 (ver la explicación del triage) | 0 |

La alerta S4502 de SonarQube Cloud marca que la app de Flask no tiene protección CSRF. CSRF sirve para que una web ajena no pueda hacer acciones con la sesión de un usuario. ReportAudit solo tiene endpoints GET que devuelven JSON, no usa cookies ni sesiones y no cambia nada en el servidor, así que hoy no aplica. La marqué como aceptada en SonarQube Cloud con ese comentario, y el proyecto volvió a nota A en seguridad. Si en el Lab 2 se añade un endpoint que cambie datos, hay que volver a mirarla.

Las cinco correcciones (PR #4, revisadas en el PR #30):
- H1: consulta parametrizada (`WHERE cliente = ?`).
- H2: lista de argumentos sin shell y validación por lista blanca del nombre (`\w[\w-]{0,99}\.html`). La primera versión de la expresión era vulnerable a ReDoS y CodeQL lo cazó (`py/polynomial-redos`).
- H3: `yaml.safe_load`.
- H4: PBKDF2-SHA256 con sal y 600 000 iteraciones.
- H5 y H6: fuera del código (`os.getenv`) y la clave ya no se imprime: el log solo dice si está configurada.

Las dos credenciales se dan por comprometidas y se rotan.

---

## Bloque final: publicar y demostrar (partes O a T)

### O. Secretos en el historial (Gitleaks)

Gitleaks 8.30.1 instalado en `tools/` con versión fija y SHA-256 verificado. `gitleaks git` recorre 30 commits.

| Escaneo | Comando | N.º de hallazgos | Commit(s) donde aparecen |
|---|---|---|---|
| Código actual, reglas por defecto | `gitleaks dir app` | 0 | ninguno |
| Historial, reglas por defecto | `gitleaks git .` | 1 | `dae7e25` (la API key, `generic-api-key`, línea 21). El SMTP no lo ve: es corto y poco aleatorio |
| Historial, con regla propia | `gitleaks git . -c .gitleaks.toml` | 6 | 2 en `dae7e25` (`app/reporte_auditoria.py:21-22`) y 4 en `621171c` (`docs/evidencias/gitleaks-historial.json`) |
| Historial, tras `.gitleaksignore` | `gitleaks git . -c .gitleaks.toml` | 0 | ninguno |

Los 4 hallazgos de `621171c` los provoqué yo: en octubre subí el informe de Gitleaks sin `--redact`, así que el propio informe de seguridad copió los valores. En el PR #31 lo regeneré con `--redact`, hice que la regla acepte comillas escapadas para ver el secreto dentro de un JSON y metí las 6 huellas en `.gitleaksignore`.

¿Por qué el código actual está limpio y el historial no? `gitleaks dir app` solo mira cómo están hoy los ficheros, y hoy las credenciales salen de variables de entorno. `gitleaks git .` recorre todos los commits, y el de importación sigue teniendo los valores: borrar una línea crea un commit nuevo, pero no cambia los anteriores, ni los clones ni los forks. Lo que cierra el riesgo de la Parte M es rotar las credenciales: las viejas dejan de servir. Sacarlas a `os.getenv` evita que entren otras nuevas, pero no arregla las que ya están publicadas. La baseline (`.gitleaksignore`) tampoco arregla nada: solo deja registrado que esas huellas ya están rotadas, para que la puerta vigile las nuevas.

### P. Puertas obligatorias en main

| Check | ¿Exigido en main? | Resultado en el PR de prueba (#34, `test/puerta-sca`) |
|---|---|---|
| SAST - SonarQube Cloud | Sí | ✓ verde |
| SAST - CodeQL | Sí | ✓ verde |
| SCA - pip-audit | Sí | ✗ rojo: «Found 13 known vulnerabilities in 1 package» (werkzeug 3.0.1). Merge bloqueado; cerrado sin fusionar |
| Secretos - Gitleaks | Sí | ✓ verde |

Además: una aprobación obligatoria, conversaciones resueltas, rama al día con `main`, secret scanning y push protection activados.

Problema que encontré: la primera vez el check de pip-audit falló, pero por el motivo equivocado (`ResolutionImpossible`). La acción `pypa/gh-action-pip-audit@v1.1.0` que pone la guía no tiene la opción `disable-pip`: la ignora sin avisar, y pip intenta resolver el lockfile en vez de auditarlo tal cual. En el PR #35 cambié a la CLI fijada (`pip-audit==2.10.1 -r requirements.txt --no-deps --disable-pip`) y repetí la prueba: entonces sí falló por las vulnerabilidades, que era lo que la prueba tenía que demostrar.

### Q. Divulgación coordinada (simulacro)

- Informe recibido de: [@marcosgaarciiia](https://github.com/marcosgaarciiia), por Report a vulnerability (el canal privado)
- Borrador de aviso: GHSA-mh3f-v867-cm98, aceptado como borrador, sin CVE solicitado y sin publicar (solo lo ven los colaboradores)
- Severidad y vector: 7.5 High, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- CWE: CWE-89 (inyección SQL en `/reportes?cliente=`)
- Versiones afectadas / corregida: `< 1.0.0` / `1.0.0`
- Créditos: Marcos como *Reporter*

`SECURITY.md` (PR #32): versiones con soporte (1.x hasta el 31-10-2031), canal privado, plazos (acuse en 3 días hábiles, evaluación en 10, divulgación en 90), *safe harbour*, alcance y cómo verificar las versiones.

### R. Versión 1.0.0 verificable

La v1.0.0 la publicó el workflow `publicar-version.yml` (PR #33) al subir la etiqueta sobre `main` (`4bf8490`). Tiene 5 archivos: `reportaudit-1.0.0.tar.gz`, `reportaudit-sbom.cdx.json`, `SHA256SUMS`, `reportaudit-provenance.sigstore.json` y `reportaudit-sbom.sigstore.json`. La release de octubre (solo 2 SBOM y sin paquete) la borré y rehice la etiqueta.

| Comprobación | Comando | Resultado |
|---|---|---|
| Huellas SHA-256 | `sha256sum -c SHA256SUMS` | OK en `reportaudit-1.0.0.tar.gz` y `reportaudit-sbom.cdx.json` |
| Procedencia (SLSA) | `gh attestation verify reportaudit-1.0.0.tar.gz --repo Tonsete/reportaudit-lab` | Verification succeeded: `publicar-version.yml@refs/tags/v1.0.0` |
| SBOM atestado | `gh attestation verify reportaudit-1.0.0.tar.gz --repo Tonsete/reportaudit-lab --predicate-type https://cyclonedx.org/bom` | Verification succeeded con el predicado `https://cyclonedx.org/bom` |
| Archivo alterado | `gh attestation verify alterado.tar.gz --repo Tonsete/reportaudit-lab` | Falla: la huella cambia (`f1200974…` frente a `4ae392f1…`) y GitHub no tiene ninguna atestación para ella (HTTP 404) |

Qué ataque detecta cada comprobación:
- Las huellas detectan una descarga corrupta o cambiada por el camino, pero solo si el atacante no cambia también `SHA256SUMS`, que está en el mismo sitio.
- La procedencia detecta un paquete que no salió de mi workflow, de mi repo y de esa etiqueta (por ejemplo, uno sustituido en la Release o en un espejo). El atacante no puede falsificar la firma de Sigstore.
- El SBOM atestado detecta un inventario cambiado o que no corresponde a ese paquete.
- Ninguna detecta que el código ya fuera malicioso o vulnerable antes de construirse, ni un workflow comprometido: en ese caso la procedencia dice la verdad sobre quién lo construyó, pero lo construido es malo. Eso lo cubren los checks de cada PR y la revisión de los workflows.

### S. Madurez (OpenSSF Scorecard)

Análisis del 27-11-2026 sobre `4bf8490` ([scorecard.dev](https://scorecard.dev/viewer/?uri=github.com/Tonsete/reportaudit-lab)):

| Check | Puntuación (de 0 a 10) | Qué la explica |
|---|---|---|
| Puntuación global | 6.1 | En octubre era 4.5. Subieron Security-Policy (4 → 10), Token-Permissions (0 → 10) y SAST (9 → 10) |
| Maintained | 0 | El repo tiene menos de 90 días. No es un problema de seguridad: mide actividad, no calidad |
| Signed-Releases | 0 | El análisis es de antes de publicar la v1.0.0 nueva; la de octubre no tenía firmas. Ahora la release lleva `.sigstore.json` y debería subir en el próximo análisis |
| License | 0 | No hay fichero LICENSE. Es un trabajo de clase; en un producto real habría que elegir una licencia |
| Pinned-Dependencies | 1 | Las actions van fijadas por etiqueta (`@v7`), no por hash. Una etiqueta se puede mover, que es justo lo del caso Trivy de 2026. Dependabot las vigila; fijarlas por hash es la mejora pendiente |
| Code-Review | 5 | 5 de 10 cambios aprobados: los PRs de septiembre y octubre (#1-#25) se fusionaron sin aprobación porque todavía no tenía compañero revisor asignado. Desde el #27 todos llevan la aprobación de Marcos y `main` la exige |

También están a 0 Fuzzing, CII-Best-Practices y Contributors, que no tienen sentido en un proyecto de clase de un alumno. Branch-Protection sale «sin dato» porque el token del workflow no puede leer las reglas clásicas, pero la protección existe (Parte P). Lo que sí está a 10: Dangerous-Workflow, Dependency-Update-Tool, Binary-Artifacts, Security-Policy, Token-Permissions, Vulnerabilities, SAST y CI-Tests (12 de 12 PRs con CI).

### T. Expediente de evidencias

Ver [`docs/cra/expediente-evidencias.md`](cra/expediente-evidencias.md): 12 requisitos de la CRA, cada uno con su evidencia, su enlace y cómo lo comprueba un tercero.

---

## Preguntas de comprobación (sección 7 de la guía)

1. ¿Qué vive en cada sitio? En la guía, Windows tiene el navegador y la ventana de VS Code; Ubuntu (WSL2), el proyecto, Python, el venv, Git y las herramientas; y GitHub, el repo remoto, los PRs, Actions y los paneles de seguridad. Se trabaja en Ubuntu porque es el mismo sistema que el servidor y que los runners de Actions: lo que funciona en local funciona en el pipeline. Yo uso macOS, que también es Unix: tengo el mismo bash, las mismas rutas y los mismos binarios (en su versión darwin/arm64), así que la idea se cumple sin WSL. Lo único distinto es que el instalador baja los binarios de macOS.

2. Directa vs transitiva. Una directa la elijo yo y la escribo en `requirements.in`: `flask`, que en `requirements.txt` pone `# via -r requirements.in`. Una transitiva me llega porque la necesita otra: `werkzeug` aparece en mi `sbom.cyclonedx.json` como `pkg:pypi/werkzeug@3.0.1` y en `requirements.txt` pone `# via flask`. Yo nunca pedí Werkzeug, pero 7 de las 13 vulnerabilidades eran suyas.

3. Source y sink. El *source* es por donde entra un dato que controla otro (el usuario). El *sink* es la función donde ese dato hace daño si llega sin limpiar. Ejemplo real: `request.args.get("cliente")` en `servicio.py:41` (source) → `buscar_reportes_cliente(cliente)` → `cursor.execute(query)` en `reporte_auditoria.py:42` (sink).

4. o'brien_ltd. El apóstrofo de `o'brien` cerraba la cadena SQL antes de tiempo: `WHERE cliente = 'o'brien_ltd'`, y lo que quedaba (`brien_ltd'`) era sintaxis inválida. Eso demuestra la inyección porque el dato del usuario se está interpretando como parte de la orden SQL. Si un apóstrofo cambia la consulta, otra entrada pensada (`' OR '1'='1`) puede cambiarla a propósito.

5. Hook de Semgrep. Actúa antes de que el commit exista, en mi máquina y en segundos: el código inseguro ni siquiera llega al repo. SonarQube Cloud y CodeQL avisan después, en el PR. Pero el hook solo no basta: vive en mi copia local, cualquiera se lo salta con `--no-verify` o simplemente no lo instala, y sus reglas son de patrones (no siguió el flujo de H1 y H2). La puerta de verdad es el pipeline obligatorio en `main`.

6. Cada una detectó una cosa distinta. Es normal, porque cada herramienta usa otra técnica. CodeQL sigue el flujo del dato (H1, H2), pero no ve el YAML porque el fichero no viene del usuario. Semgrep busca patrones (H3, H4). Trivy y Gitleaks buscan secretos por formato, y solo Gitleaks con una regla propia vio el SMTP. Mi matriz no tiene ninguna fila con ✓ en todas las columnas ni ninguna columna con ✓ en todas las filas. Por eso se combinan.

7. ¿Por qué el PR de código no cerró las alertas de Dependabot y al revés? Porque miran cosas distintas. CodeQL analiza mi código: su alerta se cierra cuando cambia el código de esa línea, y el PR de Dependabot no toca código. Dependabot compara versiones de `requirements.txt` con la base de avisos: su alerta se cierra cuando cambia la versión, y mi PR de código no toca versiones. En mi caso, además, mezclé las dos cosas en el PR #4, que es justo lo que la guía quiere evitar.

8. Borrar vs corregir un secreto. Borrar la línea crea un commit nuevo, pero el valor sigue en el historial, en los clones y en los forks (Gitleaks lo encuentra en `dae7e25`). Corregir de verdad es rotar la credencial, para que la vieja no sirva, y sacarla del código a una variable de entorno o a un gestor de secretos, para que la nueva no vuelva a entrar.

9. VEX. Ignorar una alerta no deja rastro: vuelve a salir en el siguiente escaneo y nadie sabe por qué se descartó. El VEX deja escrito, en un formato que las herramientas pueden leer, qué vulnerabilidad, en qué producto, quién lo decidió, cuándo y con qué argumento. El mío dice que CVE-2024-34069 (depurador de Werkzeug) es `not_affected` en `werkzeug@3.0.1`, porque el código vulnerable no está en el camino de ejecución: `servicio.py` arranca con `debug=False`. Aun así actualicé Werkzeug, porque el VEX no es una excusa para no actualizar.

10. El instalador. Antes de ejecutar nada, descarga el binario de una versión exacta y fijada, descarga el `checksums.txt` de esa versión, calcula el SHA-256 y, si no coincide, no instala. Eso detecta una descarga corrupta o cambiada por el camino. Lo que no puede garantizar es que la publicación oficial sea buena: en el caso Trivy de marzo de 2026, los atacantes reescribieron 76 de las 77 etiquetas, y la huella publicada era la del binario malicioso. Fijar versiones revisadas ayuda; verificar la firma o la procedencia de la publicación lo cerraría mejor.

11. Gitleaks: código limpio, historial no. `gitleaks dir app` mira el estado actual, que ya lee las credenciales de variables de entorno. `gitleaks git .` recorre los 30 commits del historial, y el de importación (`dae7e25`) sigue teniendo los valores. Lo que cierra el riesgo es rotarlas. La baseline solo registra que esas huellas ya no valen.

12. Ratchet. Si se hubiera exigido pip-audit en la Parte G, ningún PR se habría podido fusionar (ni el de Semgrep ni el de Dependabot) mientras werkzeug 3.0.1 y jinja2 3.1.2 estuvieran en `requirements.txt`. El trinquete es primero limpiar y después prohibir volver atrás. En mi repo: en el PR #4 dejé las dependencias en 0 vulnerabilidades, en el #21 (y después en el #35) añadí la puerta, y el PR #34 demuestra que ya no se puede volver a meter una versión vulnerable.

13. Alerta de Dependabot vs check SCA - pip-audit. La alerta informa en la pestaña Security y propone un PR, pero no bloquea nada: puedo seguir fusionando. El check obligatorio corre en cada PR y, si el PR deja una dependencia vulnerable en el lockfile, no se puede fusionar. Uno avisa de lo que ya está en `main`; el otro impide que entre.

14. gh attestation verify. Demuestra que `reportaudit-1.0.0.tar.gz` lo construyó mi workflow `publicar-version.yml`, desde `Tonsete/reportaudit-lab` y la etiqueta `v1.0.0`, y que nadie lo ha tocado después: la firma es de Sigstore y está ligada a la identidad del workflow. No demuestra que el código sea seguro: eso lo dicen los checks y el SBOM. `SHA256SUMS` no basta porque está en el mismo sitio que el paquete: quien cambie uno puede cambiar el otro. La firma no la puede falsificar.

15. Canal privado. Un Issue es público: publicaría la vulnerabilidad y cómo explotarla antes de que exista el parche, y los usuarios quedarían expuestos. El canal privado deja corregir primero y publicar después (divulgación coordinada). `SECURITY.md` es el contrato: cómo informar, qué versiones tienen soporte, qué plazos esperar y que no se va a perseguir a quien informe de buena fe.

16. Maintained = 0. No es un problema de seguridad. Mide si ha habido actividad durante 90 días, y el repo es más nuevo que eso. Scorecard mide prácticas, no seguridad, y una nota baja hay que leerla por su causa: unas importan (Pinned-Dependencies) y otras no aplican (Fuzzing, Contributors). Lo mismo al revés: un 10 en Vulnerabilities no significa que el código sea seguro, solo que no hay CVEs conocidos en las dependencias.

17. Expediente vs Práctica 2 (B5). En la B5 relacioné en teoría los requisitos del Anexo I de la CRA con prácticas y herramientas. Ahora casi todas existen de verdad y se pueden abrir: el SBOM atestado en la release, los checks SAST y SCA en cada PR, la firma Sigstore, `SECURITY.md` con su canal privado, el aviso del simulacro y la protección de `main`. La columna nueva, «cómo lo verifica un tercero», es la diferencia: en la P2 eran ideas; aquí son comandos que cualquiera puede ejecutar sin fiarse de mí. Lo que sigue sin existir es la evaluación de riesgos documentada, la documentación técnica completa del Anexo VII, la declaración UE de conformidad y el marcado CE.
