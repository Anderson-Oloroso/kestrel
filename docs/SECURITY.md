# Política de Seguridad y Modelado de Amenazas (STRIDE) — Kestrel

> **Versión del documento:** 1.0 (alineado con Kestrel `0.1.0` Pre-Alpha)  
> **Última revisión:** 2026-12-19  
> **Audiencia:** Mantenedores, contribuidores, operadores DevSecOps e investigadores de seguridad.

---

## 1. Alcance y Mentalidad de Defensa en Frontera

**Kestrel** es un escáner de seguridad y auditoría SAST/DevSecOps para repositorios locales y remotos, construido en **Python 3.12+** con CLI (`typer`, `rich`) y API HTTP (`fastapi`, `uvicorn`, `pydantic` v2).

A diferencia de una aplicación CRUD convencional, **un escáner de seguridad procesa por definición entrada hostil y no confiable**: repositorios clonados de terceros, nombres de archivo arbitrarios, enlaces simbólicos maliciosos, archivos binarios o gigantes diseñados para agotar recursos, líneas minificadas preparadas para disparar *backtracking* catastrófico en regex, manifiestos manipulados y respuestas externas de APIs de vulnerabilidades.

Este documento aplica **modelado de amenazas STRIDE directamente sobre el propio escáner Kestrel** (no sobre los repositorios analizados).

> **Transparencia sobre estado de implementación:** En la versión `0.1.0` (bootstrap inicial), los módulos de `src/kestrel/{api,cli,core,reporters,scanners}` contienen únicamente la estructura base. Los controles de `pyproject.toml` (`ruff` con reglas `S`, `mypy --strict`, `requires-python >=3.12`) y los valores seguros de `.env.example` ya están vigentes. Cada mitigación en la tabla STRIDE indica explícitamente si está **Activa (bootstrap)**, es **Obligatoria (diseño de módulo)** o corresponde a **Fase 4 (contenedorización/remoto)**. Ningún cambio que debilite estos invariantes debe llegar a producción.

### Principios Rectores

1. **Zero Trust sobre el repositorio objetivo:** Ningún archivo, ruta, enlace, manifiesto ni nombre de dependencia del repositorio se considera confiable.
2. **Análisis estrictamente estático:** Kestrel nunca ejecuta código, hooks de Git, scripts de build (`setup.py`, `Makefile`, `postinstall`) ni binarios del objetivo.
3. **Ejecución acotada (*Bounded Execution*):** Toda operación de E/S en disco, CPU (regex/entropía), red (OSV.dev) y almacenamiento temporal tiene límites explícitos y deterministas.
4. **Fallo seguro (*Fail Closed / Explicit Incomplete*):** Si una validación de frontera falla, se rechaza la operación. Si una consulta externa falla (p. ej. OSV.dev inaccesible), el escaneo marca la verificación como `incomplete`/`error`; jamás informa «sin vulnerabilidades».
5. **No amplificación de secretos:** Un hallazgo nunca debe exponer el secreto completo por defecto en logs, terminal, reportes ni respuestas HTTP.
6. **Privilegio mínimo:** Enlazado por defecto a loopback (`127.0.0.1`), clonado sin privilegios ni hooks y ejecución en contenedor con usuario no-root.

---

## 2. Arquitectura y Fronteras de Confianza

```mermaid
flowchart LR
    U["Usuario CLI / Cliente API"]
    subgraph TB1["TB-1: Frontera de Entrada (CLI / FastAPI)"]
        CLI["kestrel.cli (Typer / Rich)"]
        API["kestrel.api (FastAPI / Pydantic v2)"]
    end
    subgraph CORE["kestrel.core (Motor y Límites)"]
        VAL["Validador de Rutas y Raíz"]
        GIT["Clonador Git Aislado (TB-3)"]
        WALK["Walker Seguro (no-symlink, cuotas)"]
    end
    subgraph SCAN["kestrel.scanners"]
        SEC["SecretScanner (regex lineal + entropía acotada)"]
        DEP["DependencyAuditor (parsers acotados)"]
    end
    subgraph TB2["TB-2: Sistema de Archivos Objetivo"]
        FS["Repo Local / TempDir (0o700)"]
    end
    subgraph TB4["TB-4: Red Saliente"]
        OSV["https://api.osv.dev (TLS estricto)"]
    end
    subgraph OUT["kestrel.reporters"]
        REP["Finding Redactado / JSON / Rich escapado"]
    end

    U --> CLI
    U --> API
    CLI --> VAL
    API --> VAL
    VAL --> GIT
    GIT --> FS
    VAL --> FS
    FS --> WALK
    WALK --> SEC
    WALK --> DEP
    DEP -->|"Solo ecosystem/name/version"| OSV
    OSV -->|"Respuesta validada (Pydantic)"| DEP
    SEC --> REP
    DEP --> REP
    REP --> U
```

| Frontera | Descripción | Datos que la cruzan | Riesgo principal |
| :--- | :--- | :--- | :--- |
| **TB-1** | Entrada CLI (`typer`) y HTTP (`fastapi`) | Rutas locales, URLs remotas, flags de configuración, límites | LFI/Path Traversal vía API, *argument injection*, DoS de peticiones |
| **TB-2** | Sistema de archivos del repositorio analizado | Rutas, symlinks, junctions, bytes crudos, manifiestos, nombres de archivo | Escape de raíz, symlink loops, OOM/CPU DoS, archivos especiales (FIFO) |
| **TB-3** | Invocación de subproceso `git` (repos remotos) | URL del repositorio, config de Git, objetos/hooks del repo remoto | RCE por hooks/filtros/`ext::`, fuga de credenciales, *clone bomb* |
| **TB-4** | Red saliente hacia `api.osv.dev` (y Git remoto) | Consultas JSON de dependencias y respuestas HTTP externas | SSRF, redirecciones maliciosas, agotamiento de conexiones, envenenamiento de salida |

---

## 3. Matriz de Modelado de Amenazas STRIDE

Escala de riesgo inherente (sin mitigación): **Crítica**, **Alta**, **Media**, **Baja**.

| ID | Categoría | Amenaza / Escenario de ataque | Componente afectado | Riesgo | Mitigación concreta en código / configuración | Estado |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **S-01** | **Spoofing** | Un atacante en la red o mediante redirección/DNS spoofing suplanta a `api.osv.dev` para ocultar CVEs o inyectar payloads falsos. | `scanners.DependencyAuditor` | Alta | URL base fija `https://api.osv.dev`, TLS estricto (`verify=True`, TLS 1.2+), `follow_redirects=False` y validación de esquema con Pydantic v2. | Obligatoria (diseño) |
| **S-02** | **Spoofing** | Acceso no autorizado a la API FastAPI expuesta accidentalmente en `0.0.0.0` sin autenticación. | `api` (FastAPI / Uvicorn) | Alta | `KESTREL_API_HOST=127.0.0.1` por defecto en `.env.example`. Para despliegues no-loopback, exigir autenticación (API key/mTLS/reverse proxy) y CORS restrictivo. | Activa (`.env.example`) / Obligatoria (API) |
| **S-03** | **Spoofing** | Inyección de secuencias ANSI o markup Rich en nombres de archivo, líneas o descripciones de OSV para falsificar un reporte visual («0 hallazgos»). | `reporters` (`rich`), `cli` | Media | Eliminar caracteres de control (`\x1b`, `\r`, `\x00`) y aplicar `rich.markup.escape()` a todo texto proveniente del repo u OSV antes de imprimir. | Obligatoria (diseño) |
| **T-01** | **Tampering** | Path Traversal (`../../etc/passwd`, `..\`, `%2e%2e%2f`, streams NTFS `:$DATA`) para hacer que Kestrel lea archivos fuera del repositorio objetivo. | `core` (path resolver), `api` | Crítica | `Path.resolve(strict=True)` + `resolved.relative_to(root_resolved)` (o `is_relative_to`), rechazo de `\x00` y rutas de dispositivo Windows, allowlist de raíces en modo API. | Obligatoria (diseño) |
| **T-02** | **Tampering** | Manipulación de la respuesta de OSV.dev o *poisoning* de campos JSON (p. ej. `summary` con markup o payloads enormes) para alterar reportes o downstream. | `scanners.DependencyAuditor`, `reporters` | Media | Streaming con tope de bytes, validación estricta con Pydantic v2 (tipos, longitudes máximas, `extra="ignore"`), escapado contextual en cada reporter (JSON/Rich/HTML). | Obligatoria (diseño) |
| **T-03** | **Tampering** | Repositorio remoto incluye `.git/config`, hooks, filtros smudge/clean o submódulos diseñados para alterar el flujo o el host durante el clonado. | `core` (clonador remoto) | Crítica | Invocar `git` con `shell=False`, `--`, `-c core.hooksPath=/dev/null` (o dir vacío portable), `-c core.symlinks=false`, `-c core.fsmonitor=false`, `-c protocol.file.allow=never`, `-c protocol.ext.allow=never`, `--no-recurse-submodules`, `GIT_LFS_SKIP_SMUDGE=1`. | Obligatoria (Fase 4 / remoto) |
| **R-01** | **Repudiation** | Un fallo de red hacia OSV.dev o la omisión de archivos gigantes/binarios se confunde silenciosamente con un escaneo limpio, impidiendo auditar cobertura real. | `core`, `scanners`, `reporters` | Media | Registrar en el reporte contadores explícitos (`scanned_files`, `skipped_binary`, `skipped_size`, `skipped_symlink`, `osv_status`: `ok \| partial \| error`) e ID de correlación (`scan_id`) por ejecución. | Obligatoria (diseño) |
| **R-02** | **Repudiation** | Ausencia de trazabilidad de quién disparó escaneos costosos o contra qué objetivo en modo API. | `api` | Baja | Logging estructurado en `KESTREL_LOG_LEVEL` con `scan_id`, timestamp UTC, hash/ruta sanitizada del objetivo, duración y estado final (sin secretos ni URLs con credenciales). | Obligatoria (diseño) |
| **I-01** | **Information Disclosure** | Exposición del secreto completo detectado en logs, salida Rich de CLI, reportes JSON o respuestas HTTP de la API. | `core` (`Finding`), `scanners.SecretScanner`, `reporters`, `api` | Crítica | Redacción/enmascaramiento obligatorio al construir `Finding` (nunca almacenar ni emitir el secreto en claro por defecto), enmascarar **todas** las coincidencias en `snippet`, filtros de redacción en `logging`. | Obligatoria (diseño) |
| **I-02** | **Information Disclosure** | Un enlace simbólico o *junction* dentro del repo apunta a `~/.ssh/id_rsa`, `/etc/shadow` o `%USERPROFILE%\.aws\credentials`. | `core` (file walker) | Crítica | `os.walk(..., followlinks=False)`, comprobar `is_symlink()` / `Path.is_junction()` y `stat.S_ISREG()`, y validar `is_relative_to(root_resolved)` antes de abrir. | Obligatoria (diseño) |
| **I-03** | **Information Disclosure** | Fuga de trazas internas (`traceback`), rutas absolutas del servidor o variables de entorno ante errores no controlados en FastAPI. | `api` | Alta | Manejadores globales de excepciones en FastAPI que devuelvan respuestas genéricas con `scan_id` cuando `KESTREL_ENV=production`; ocultar detalles internos al cliente. | Obligatoria (diseño) |
| **I-04** | **Information Disclosure** | Fuga de nombres de paquetes privados/internos al enviar manifiestos completos a `api.osv.dev` o envío accidental de código fuente. | `scanners.DependencyAuditor` | Media | Enviar únicamente tuplas `{ecosystem, name, version}`; soportar modo `--offline` / deshabilitar consulta OSV para repositorios con paquetes internos sensibles. | Obligatoria (diseño) |
| **I-05** | **Information Disclosure** | SSRF vía URL de consulta OSV o URL de clonado remoto apuntando a `169.254.169.254` (metadata cloud), `127.0.0.1` o red interna. | `scanners.DependencyAuditor`, `core` (clonador remoto) | Crítica | URL base hardcodeada (`https://api.osv.dev`) sin input del usuario; en clonado remoto exigir esquema `https://`, allowlist de hosts y verificación de IPs `addr.is_global` post-resolución; `follow_redirects=False`. | Obligatoria (diseño / remoto) |
| **I-06** | **Information Disclosure** | Filtración de tokens de acceso en línea de comandos (`argv` visible en `/proc`), logs o reportes al clonar repos privados. | `core` (clonador remoto), `cli` | Alta | Rechazar/enmascarar `user:token@host` en URLs logueadas; nunca pasar tokens en `argv`; preferir credenciales externas/efímeras y limpiar variables temporales tras el comando. | Obligatoria (remoto) |
| **D-01** | **Denial of Service** | Archivos enormes, *zip/JSON bombs* o archivos especiales (FIFO/dispositivos) agotan la memoria RAM o bloquean indefinidamente el proceso. | `core` (file walker), `scanners` | Alta | Límite `KESTREL_MAX_FILE_SIZE_BYTES=1048576` (1 MiB), `st_size` + lectura acotada (`read(max + 1)`), verificación `stat.S_ISREG()`, omisión de binarios y directorios pesados (`.git`, `node_modules`, `.venv`). | Activa (`.env.example`) / Obligatoria (código) |
| **D-02** | **Denial of Service** | *Symlink loop* (ciclo `a -> b -> a` o enlace a `/`) provoca recursión infinita, agotando CPU/descriptores de archivo. | `core` (file walker) | Alta | `followlinks=False` por defecto; si se permite seguimiento controlado en un modo futuro, mantener `visited_dirs: set[tuple[int, int]]` con `(st_dev, st_ino)` y tope de profundidad. | Obligatoria (diseño) |
| **D-03** | **Denial of Service** | **ReDoS** por reglas regex con *backtracking* catastrófico o líneas minificadas de cientos de KiB en `SecretScanner`. | `scanners.SecretScanner` | Alta | Patrones lineales libres de cuantificadores anidados, pre-filtros literales, `MAX_LINE_LENGTH` (p. ej. 4096 chars), cálculo acotado de entropía de Shannon y tests de regresión con inputs patológicos. | Obligatoria (diseño) |
| **D-04** | **Denial of Service** | Agotamiento de sockets, descriptores o cuelgues en `DependencyAuditor` por lentitud de OSV.dev o miles de dependencias concurrentes. | `scanners.DependencyAuditor` | Alta | `httpx.Timeout` explícito alineado con `KESTREL_HTTP_TIMEOUT_SECONDS=10.0`, `asyncio.Semaphore` acotando concurrencia, `httpx.Limits`, lotes (`/v1/querybatch`) y backoff exponencial con máximo de reintentos. | Activa (`.env.example`) / Obligatoria (código) |
| **D-05** | **Denial of Service** | *Clone bomb*, *tarpit* o múltiples escaneos simultáneos agotan disco, CPU o memoria del contenedor/host. | `core` (clonador remoto), `api`, Docker | Alta | `--depth=1 --single-branch --no-tags`, timeout de subproceso `git`, limpieza temporal garantizada (`finally`), límites de concurrencia en API y `memory`/`cpus`/`pids_limit`/`tmpfs` acotados en contenedor. | Obligatoria (Fase 4) |
| **E-01** | **Elevation of Privilege** | Ejecución arbitraria de código (RCE) mediante hooks de Git, `ext::sh -c ...` o *argument injection* (`--upload-pack=...`) en URL remota. | `core` (clonador remoto) | Crítica | `subprocess` / `create_subprocess_exec` siempre con `shell=False`, separador `--`, allowlist estricta `https://`, `-c core.hooksPath=/dev/null`, `-c protocol.ext.allow=never`, `-c core.fsmonitor=false`. | Obligatoria (remoto) |
| **E-02** | **Elevation of Privilege** | Un fallo de parser o escape en el escáner ejecutado como `root` compromete el host o el contenedor completo. | Despliegue Docker / CI | Crítica | En Fase 4, ejecutar como usuario dedicado no-root (UID ≥ 10001), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true` y `tmpfs` con `noexec,nosuid,nodev`. Sin montar `/var/run/docker.sock`. | Obligatoria (Fase 4) |
| **E-03** | **Elevation of Privilege** | Vulnerabilidad en dependencias de Kestrel (supply chain) introduce ejecución remota o bypass de controles. | `pyproject.toml` / imagen Docker | Alta | Dependencias mínimas en `pyproject.toml`, lockfile con versiones fijadas, análisis estático con `ruff` (`S`) y `mypy --strict`, escaneo continuo de las propias dependencias de Kestrel en CI. | Parcial (`ruff S` y `mypy` activos) |

---

## 4. Vectores de Ataque y Mitigaciones Obligatorias en Detalle

### 4.1 Path Traversal y Escapes de Directorio

- **Vector de ataque:** Un usuario de la API o un manifiesto/referencia interna suministra rutas relativas (`../../../etc/passwd`), separadores Windows/POSIX mezclados (`..\..\windows\win.ini`), codificación URL (`%2e%2e%2f`), bytes nulos (`file.py\x00.png`), nombres reservados de dispositivo Windows (`CON`, `NUL`, `AUX`, `\\.\PhysicalDrive0`) o *Alternate Data Streams* NTFS (`file.txt:$DATA`).
- **Invariante defensiva:** Todo archivo candidato debe resolverse canónicamente y comprobarse **estrictamente contenido** dentro de la raíz canónica del escaneo mediante `Path.resolve()` y `relative_to()`.
- **Requisitos de implementación:**
  1. Rechazar cualquier cadena de ruta que contenga `\x00`, prefijos UNC de dispositivo (`\\.\`, `\\?\`) o `:$DATA` en Windows.
  2. Resolver la raíz una sola vez con `root = target_path.resolve(strict=True)` y verificar que sea un directorio real.
  3. Por cada ruta candidata:

     ```python
     from pathlib import Path


     def resolve_within_root(root: Path, candidate: Path) -> Path:
         """Devuelve la ruta resuelta si permanece estrictamente dentro de `root`."""
         raw = str(candidate)
         if "\x00" in raw:
             raise ValueError("Null byte detected in path")

         root_resolved = root.resolve(strict=True)
         resolved = candidate.resolve(strict=True)

         # Lanza ValueError si `resolved` escapa de `root_resolved`
         resolved.relative_to(root_resolved)
         return resolved
     ```

  4. En la API FastAPI, **no** permitir escanear rutas arbitrarias del servidor por defecto: exigir una allowlist explícita de directorios base permitidos (`allowed_roots`) cuando se acepten rutas locales, o limitar la API remota a repositorios clonados en un `TemporaryDirectory` aislado.
  5. **Mitigación TOCTOU:** En sistemas POSIX, abrir archivos con `os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)` y operar siempre sobre el descriptor de archivo abierto (`fstat` sobre el FD en lugar de `stat` previo sobre la ruta). En Windows, comprobar `is_symlink()`, `Path.is_junction()` y que `FILE_ATTRIBUTE_REPARSE_POINT` no esté activo.
- **Pruebas requeridas:** Rutas con `../`, `..\\`, `%2e%2e%2f`, prefijo hermano (`/tmp/repo` vs `/tmp/repo-evil` — `str.startswith()` falla aquí, `relative_to()` acierta), byte nulo y rutas fuera de `allowed_roots` en FastAPI.

---

### 4.2 Symlink Loops y Enlaces Simbólicos Fuera de Raíz

- **Vector de ataque:**
  - *Escape:* `repo/config.yaml -> /etc/passwd` o un *NTFS directory junction* apuntando a `%USERPROFILE%\.ssh`.
  - *Ciclo (loop):* `repo/a/loop -> repo/a` o `repo/a/b -> repo/a` que provoca recursión infinita o lectura duplicada masiva (amplificación de DoS).
  - *Archivo especial:* Un FIFO (named pipe) o dispositivo (`/dev/zero`) que bloquea el hilo de lectura para siempre o agota RAM.
- **Invariante defensiva:** No seguir enlaces simbólicos ni junctions por defecto y verificar que cada entrada procesada sea un archivo regular (`S_ISREG`).
- **Requisitos de implementación:**
  1. Recorrer árboles de directorios con `os.walk(root_resolved, topdown=True, followlinks=False)` y podar `dirnames[:]` *in-place*.
  2. Descartar cualquier entrada donde `entry_path.is_symlink()` o (en Python 3.12+ sobre Windows) `entry_path.is_junction()` sea `True`, incrementando `skipped_symlink` en las métricas del escaneo.
  3. Verificar con `lstat()` que el objetivo sea estrictamente un archivo regular (`stat.S_ISREG(st.st_mode)`). Rechazar FIFOs, sockets y dispositivos de bloque/carácter.
  4. Si en una versión futura se introduce un flag explícito para seguir enlaces internos, será obligatorio mantener:
     - Un conjunto `visited_dirs: set[tuple[int, int]]` indexado por `(st.st_dev, st.st_ino)` para romper ciclos de inmediato.
     - Validación `resolve_within_root(root_resolved, target)` para cada enlace seguido.
     - Límite estricto de profundidad máxima de directorios (p. ej. `max_depth = 32`).
- **Pruebas requeridas:** Symlink apuntando fuera de la raíz, symlink roto (no debe lanzar excepción no controlada), ciclo mutuo `dir_a -> dir_b -> dir_a`, directorio junction en Windows (omitido en POSIX si no aplica) y archivo FIFO en Linux.

---

### 4.3 Denegación de Servicio (DoS) por Memoria, CPU y Disco

- **Vector de ataque:** Repositorio que contiene un archivo de 500 MiB (o un archivo disperso/generado), miles de archivos autogenerados, un `package-lock.json` manipulado, archivos binarios grandes (imágenes, modelos ML, SQLite dumps) o árboles enormes como `node_modules/` y `.git/objects/`.
- **Invariantes defensivas y límites obligatorios:**

  | Parámetro | Valor por defecto | Variable / Origen | Propósito |
  | :--- | :--- | :--- | :--- |
  | Tamaño máximo por archivo | `1_048_576` bytes (1 MiB) | `KESTREL_MAX_FILE_SIZE_BYTES` (`.env.example`) | Prevenir OOM y latencia extrema por archivo |
  | Prefijo de detección binaria | `8_192` bytes (8 KiB) | Constante en `core` | Detectar `\x00` o contenido no textual sin leer el archivo entero |
  | Directorios excluidos por defecto | `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.mypy_cache`, `.ruff_cache`, `.pytest_cache`, `dist`, `build`, `target`, `.tox`, `.cache`, `vendor` | Constante en `core` (poda en `dirnames`) | Evitar ruido, falsos positivos y agotamiento de E/S |
  | Profundidad máxima de directorios | `32` niveles *(propuesto)* | Config `core` | Acotar pila y recorridos patológicos |
  | Límite de archivos / bytes totales por escaneo | p. ej. `10_000` archivos / `100` MiB acumulados *(propuesto)* | Config `core` | Contener repositorios con cientos de miles de micro-archivos |
  | Tamaño máximo de manifiesto parseado | `2` MiB *(propuesto)* | `DependencyAuditor` | Mitigar *JSON/TOML bombs* |

- **Requisitos de implementación:**
  1. **Doble verificación de tamaño:** Comprobar `st.st_size > max_bytes` **antes** de leer, y además leer como máximo `fh.read(max_bytes + 1)`. Si `len(data) > max_bytes`, abortar la lectura del archivo y registrar `skipped_size` (protege contra archivos que crecen entre `stat` y `read` o pseudo-archivos que reportan `st_size == 0`).
  2. **Detección y omisión de binarios:**
     - Comprobar si la muestra inicial (`data[:8192]`) contiene el byte nulo (`b"\x00"`).
     - Calcular la proporción de bytes de control no textuales (fuera de tab, LF, CR e imprimibles); omitir si supera un umbral conservador (p. ej. `> 0.30`).
     - Decodificar estrictamente como UTF-8; si falla de forma generalizada, clasificar como binario y registrar `skipped_binary`.
  3. **Poda temprana de directorios pesados:** Filtrar `dirnames` en `os.walk(..., topdown=True)` **antes** de descender, de modo que Kestrel jamás enumere los cientos de miles de archivos de `node_modules` o `.venv`.
  4. **Límites en API FastAPI:** Restringir tamaño del cuerpo HTTP, limitar escaneos concurrentes (p. ej. semáforo global + timeout por job) y ejecutar el escaneo bloqueante de disco fuera del *event loop* (`asyncio.to_thread`).
- **Pruebas requeridas:** Archivo de `1 MiB + 1 byte` omitido, archivo con bytes `\x00` omitido, presencia de `.git`/`node_modules`/`.venv` ignorada sin recorrer su interior, y test de conteo de `skipped_size` / `skipped_binary`.

---

### 4.4 ReDoS en `SecretScanner`

- **Vector de ataque:** El módulo estándar `re` de Python utiliza un motor basado en *backtracking*. Un archivo JS minificado, un JSON de una sola línea de 900 KiB o una cadena artesanal como `"a" * 50_000 + "!"` puede congelar un worker al 100 % de CPU durante minutos si la regla contiene cuantificadores anidados (`(a+)+$`), alternancias solapadas (`(a|ab)+`) o múltiples comodines no acotados (`.*key.*=.*`).
- **Invariante defensiva:** Todas las reglas compiladas de `SecretScanner` deben ejecutarse en tiempo predecible casi lineal sobre entradas acotadas.
- **Requisitos de implementación:**
  1. **Diseño estricto de patrones regex:**
     - Prohibir cuantificadores anidados (`(...+)+`, `(...*)*`), alternancias con prefijos comunes dentro de repeticiones y `.*` sin anclaje/límite.
     - Usar cuantificadores explícitos y acotados (`{16,64}` en lugar de `+` cuando la especificación del token lo permite) y clases de caracteres disjuntas.
     - Pre-compilar patrones una sola vez (`re.compile`) al cargar el escáner.
     - Exigir **pre-filtro literal rápido** (p. ej. `if "AKIA" not in line:` o `if "ghp_" not in line:`) antes de invocar `pattern.finditer(line)`.
  2. **Límite estricto de longitud de línea:** Definir `MAX_LINE_LENGTH = 4096` caracteres (ajustable dentro de un techo duro). Si una línea excede el límite (típico en bundles minificados), truncarla en ventanas solapadas acotadas o saltarla registrando `skipped_long_line`; jamás evaluar regex complejas sobre una línea de 1 MiB completa.
  3. **Cálculo acotado de entropía de Shannon:**
     - Evaluar entropía únicamente sobre *tokens* candidatos ya extraídos por un separador lineal, con longitud acotada (ej. `16 <= len(token) <= 256`) y tras descartar cadenas de baja complejidad evidente (UUIDs conocidos, hashes de commit o rutas largas según contexto).
     - Acotar el máximo de candidatos analizados por línea y por archivo.
     - Usar `collections.Counter` (tiempo $O(n)$ respecto a la longitud del token y memoria acotada al tamaño del alfabeto):

       ```python
       import math
       from collections import Counter

       MAX_TOKEN_LEN_FOR_ENTROPY = 256
       MIN_TOKEN_LEN_FOR_ENTROPY = 16


       def shannon_entropy(token: str) -> float:
           """Calcula entropía de Shannon en bits/char sobre tokens acotados."""
           if not (MIN_TOKEN_LEN_FOR_ENTROPY <= len(token) <= MAX_TOKEN_LEN_FOR_ENTROPY):
               return 0.0
           counts = Counter(token)
           length = len(token)
           return -sum((c / length) * math.log2(c / length) for c in counts.values())
       ```

  4. **Reglas personalizadas:** No admitir expresiones regulares arbitrarias desde archivos de configuración del repositorio escaneado. Si en el futuro se permiten reglas personalizadas del operador, exigir motor lineal sin backtracking (p. ej. `google-re2`).
- **Pruebas requeridas:** Test de rendimiento/watchdog en `pytest` que ejecute **todas** las reglas de `SecretScanner` contra payloads adversariales (`"a" * 50_000 + "!"`, `"=" * 50_000`, `"sk-" + "A" * 50_000`, línea minificada de 1 MiB) exigiendo finalización por debajo de un umbral estricto (p. ej. `< 50 ms` por regla).

---

### 4.5 SSRF, Agotamiento de Conexiones y Fallos de Red en `DependencyAuditor` (OSV.dev)

- **Vector de ataque:**
  - *SSRF:* Inducir al escáner (vía configuración en el repo, cabecera `Location` de redirección o input de API) a enviar peticiones HTTP hacia `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:8000` o servicios internos de la VPC.
  - *Agotamiento de conexiones / hilos:* Un repositorio con 2 000 dependencias dispara 2 000 peticiones HTTP simultáneas, agotando puertos efímeros, descriptores o provocando bloqueo/ban `429`.
  - *Tarpit / Respuesta gigante:* Un endpoint comprometido o proxy hostil devuelve datos infinitos (chunked encoding sin fin) o 1 byte cada 9 segundos.
  - *Fuga de trazas:* Un error `httpx.RequestError` o `500` vuelca URL completa, cabeceras, proxy credentials o stack trace al cliente.
- **Invariantes defensivas:**
  1. **URL base fija / allowlist estricta:** `OSV_BASE_URL = "https://api.osv.dev"` (rutas permitidas: `/v1/query` y `/v1/querybatch`). Nunca leer la URL de OSV desde archivos del repositorio escaneado.
     - Si en el futuro se habilita un mirror corporativo opcional por variable de entorno de servidor, validar esquema `https`, host en allowlist explícita y que todas las IPs resueltas cumplan `ip.is_global and not ip.is_multicast and not ip.is_unspecified` (protección contra loopback, RFC1918, link-local/metadata y *DNS rebinding*).
  2. **Redirecciones deshabilitadas y TLS estricto:** `follow_redirects=False` y `verify=True` (TLS 1.2+). Prohibido usar `verify=False` incluso en desarrollo.
  3. **Timeouts explícitos con `httpx.Timeout`:** Derivado de `KESTREL_HTTP_TIMEOUT_SECONDS` (default `10.0` s en `.env.example`):

     ```python
     import asyncio
     import httpx

     OSV_BASE_URL = "https://api.osv.dev"
     MAX_OSV_CONCURRENCY = 5
     MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MiB

     timeout = httpx.Timeout(connect=3.0, read=10.0, write=5.0, pool=3.0)
     limits = httpx.Limits(max_connections=20, max_keepalive_connections=10)
     semaphore = asyncio.Semaphore(MAX_OSV_CONCURRENCY)

     client = httpx.AsyncClient(
         base_url=OSV_BASE_URL,
         timeout=timeout,
         limits=limits,
         follow_redirects=False,
         verify=True,
         headers={"User-Agent": "kestrel-scanner/0.1.0"},
     )
     ```

  4. **Límites de concurrencia y batching:** Agrupar consultas con `/v1/querybatch` cuando sea posible y proteger cada llamada HTTP con `async with semaphore:`.
  5. **Reintentos acotados:** Máximo 2–3 intentos con *exponential backoff + jitter* únicamente para errores transitorios (`TimeoutException`, `429`, `502`, `503`, `504`), respetando `Retry-After` acotado (ej. tope de `5.0` s). No reintentar `4xx` definitivos (`400`, `401`, `403`, `404`).
  6. **Lectura acotada y validación estricta:** Consumir la respuesta en streaming (`client.stream(...)`) contando bytes hasta `MAX_RESPONSE_BYTES` antes de llamar a `json.loads()`. Validar la estructura JSON con modelos **Pydantic v2** (tipos, longitudes máximas, `extra="ignore"`).
  7. **Manejo de errores sin fugas:** Capturar `httpx.HTTPError`, `pydantic.ValidationError` y `ValueError` traduciéndolos a errores de dominio tipados (`OSVLookupError`) con mensaje sanitizado (ej. «OSV lookup failed: timeout» o «unexpected status 503»). **Nunca** propagar excepciones crudas, cabeceras ni stack traces a la API ni a logs de usuario, y registrar `osv_status = "error" | "partial"` en el reporte.
  8. **Minimización de datos:** Enviar exclusivamente `{ecosystem, name, version}`. Nunca transmitir código fuente, rutas locales, ni archivos `.env`. Ofrecer modo offline (`--offline`) para auditorías sobre código con paquetes internos privados.
- **Pruebas requeridas:** Mocks con `httpx.MockTransport` validando timeout de lectura, rechazo de redirección `302 -> http://169.254.169.254`, respuesta > 5 MiB rechazada, JSON malformado, `429`/`503` con recuperación y que `osv_status` nunca sea `ok` ante fallo de red.

---

### 4.6 Exposición Accidental de Secretos en Logs, Reportes y Respuestas API

- **Vector de ataque:** Kestrel se ejecuta en CI/CD (cuyos logs suelen persistir meses y ser visibles para todo un equipo) o detrás de una API. Si el escáner imprime el secreto real encontrado en el `snippet`, en el objeto `Finding` o en un log de depuración (`DEBUG`), **el propio escáner se convierte en el canal de exfiltración y amplificación de secretos**.
- **Invariante defensiva:** *Redacción por defecto en origen.* El secreto completo nunca abandona la función interna de detección ni se almacena en el modelo `Finding`.
- **Requisitos de implementación:**
  1. **Política de enmascaramiento (*redaction*) en `Finding`:**
     - Nunca incluir un campo `raw_secret` en `Finding` ni persistirlo en memoria más allá del ciclo inmediato de coincidencia.
     - Para valores de longitud `>= 12`: mostrar únicamente un prefijo mínimo no sensible (hasta 4 caracteres si no compromete el secreto) + `***REDACTED***` + últimos 2 caracteres (opcional si el secreto es largo `>= 24`), junto con la longitud aproximada o exacta solo si aporta valor y un identificador no reversible truncado (`sha256[:8]` con sal o dominio separado si se requiere deduplicar hallazgos sin comparar valores en claro).
     - Para valores cortos (`< 12` caracteres): redactar completamente como `***REDACTED***`.
     - **Ejemplo ilustrativo (valor sintético):** `tok_EXAMPLE0123456789ABCDEF` → `tok_***REDACTED***EF`.
  2. **Sanitización de `snippet` / contexto de línea:** Si `Finding` conserva la línea donde ocurrió el hallazgo, ejecutar el enmascaramiento sobre **todas** las coincidencias detectadas en esa misma línea (no solo la actual), evitando filtrar accidentalmente una segunda credencial contigua en la misma línea (p. ej. `DB_PASS=...&API_KEY=...`).
  3. **Sin bypass inseguro por defecto:** No imprimir secretos en claro salvo que exista una política muy explícita en CLI local e interactiva — preferiblemente no ofrecer ningún flag `--show-secrets` en la API ni en entornos CI (`CI=true`).
  4. **Logging sanitizado:** Implementar un `logging.Filter` centralizado que enmascare patrones comunes de secretos, cabeceras `Authorization`/`Cookie` y credenciales embebidas en URLs (`https://user:pass@host` → `https://***:***@host`). Evitar `logger.debug()` con payloads crudos de archivos escaneados.
  5. **Respuestas API y errores:** En `KESTREL_ENV=production`, deshabilitar tracebacks en respuestas HTTP y restringir endpoints de diagnóstico. Aplicar `Cache-Control: no-store` en endpoints que retornen reportes de hallazgos.
  6. **Permisos de reportes en disco:** Al escribir reportes JSON/SARIF a disco en POSIX, crear el archivo con permisos restrictivos (`0o600`), ya que aun redactados contienen metadatos sensibles (rutas internas, nombres de variables, líneas de código).
  7. **Escapado de terminal:** Sanitizar caracteres de control (`\x1b`, `\r`, `\x07`, `\x00`) y aplicar `rich.markup.escape()` a cualquier string externo antes de renderizarlo con `rich`.
- **Pruebas requeridas:** Verificar que ningún secreto sintético de `tests/fixtures/` aparezca completo en la representación `str()`, `repr()`, `model_dump_json()`, salida CLI Rich, logs capturados (`caplog`) ni respuestas de la API FastAPI (incluyendo casos con dos secretos en la misma línea).

---

### 4.7 Ejecución Segura en Contenedor y Manejo Seguro de Repositorios Remotos

#### A. Clonado seguro de repositorios remotos (`git`)

- **Vector de ataque:** Un repositorio remoto malicioso contiene `.git/hooks/*`, `core.fsmonitor`, filtros Git LFS/clean/smudge, submódulos apuntando a URLs `file://` o `ext::sh -c '...'`, o una URL empezando por `--upload-pack=...` que inyecta flags en el binario `git`.
- **Invariante defensiva:** El clonado es una extracción pasiva de datos sin ejecución de hooks, scripts ni protocolos peligrosos.
- **Requisitos de implementación:**
  1. **Validación estricta de URL:**
     - Permitir únicamente el esquema `https://` (rechazar `file://`, `ext::`, `ssh://`, `git://`, `http://` por defecto).
     - En modo API, aplicar allowlist de hosts configurables y validar resolución DNS pública (`ip.is_global`).
     - Rechazar URLs que empiecen por `-` o contengan caracteres de control / espacios / saltos de línea.
  2. **Invocación segura sin shell:** Usar exclusivamente `subprocess.run(argv, shell=False, ...)` o `asyncio.create_subprocess_exec(*argv, ...)`, pasando `--` antes de la URL y del destino:

     ```python
     from pathlib import Path


     # `empty_hooks_dir` es un directorio temporal vacío (portable en POSIX y Windows);
     # en entornos exclusivamente POSIX equivale a `-c core.hooksPath=/dev/null`.
     def build_safe_git_clone_cmd(
         repo_url: str,
         dest_dir: Path,
         empty_hooks_dir: Path,
     ) -> list[str]:
         if not repo_url.startswith("https://"):
             raise ValueError("Only https:// repository URLs are allowed")
         return [
             "git",
             "-c",
             f"core.hooksPath={empty_hooks_dir}",
             "-c",
             "core.symlinks=false",
             "-c",
             "core.fsmonitor=false",
             "-c",
             "core.pager=cat",
             "-c",
             "protocol.file.allow=never",
             "-c",
             "protocol.ext.allow=never",
             "-c",
             "protocol.http.allow=never",
             "clone",
             "--depth=1",
             "--single-branch",
             "--no-tags",
             "--no-recurse-submodules",
             "--",
             repo_url,
             str(dest_dir),
         ]
     ```

     > **Nota multiplataforma:** En Linux/macOS `-c core.hooksPath=/dev/null` deshabilita completamente los hooks. En Windows (donde `/dev/null` puede comportarse de forma inconsistente según la versión de Git for Windows), usar un directorio temporal vacío o `NUL` garantiza el mismo bloqueo en ambas plataformas.

  3. **Entorno de proceso limpio:** Invocar `git` con un `env` explícito mínimo incluyendo `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null` (o equivalente vacío en Windows) y `GIT_LFS_SKIP_SMUDGE=1`. No heredar secretos innecesarios del proceso padre.
  4. **Aislamiento y limpieza temporal:** Clonar siempre en un `tempfile.TemporaryDirectory(prefix="kestrel-scan-")` con permisos `0o700`, timeout explícito de clonado (p. ej. `60` s) y limpieza garantizada en un bloque `finally` incluso ante excepciones, timeouts o cancelación (`asyncio.CancelledError`). En Windows, implementar un callback `onexc` en `shutil.rmtree` que limpie el atributo solo-lectura de `.git/objects/` antes de reintentar el borrado.
  5. **Sin ejecución posterior:** Prohibido ejecutar `pip install`, `npm install`, `setup.py`, `Makefile`, scripts de CI o linters dinámicos del repositorio clonado.

#### B. Ejecución segura en contenedor Docker (Fase 4)

- **Requisitos obligatorios del `Dockerfile` y despliegue:**
  - **Imagen base mínima:** `python:3.12-slim` (o distroless en runtime), fijada por digest/versión específica y sin herramientas de compilación innecesarias en la etapa final (*multi-stage build*).
  - **Usuario no-root obligatorio:** Crear grupo y usuario dedicado sin shell interactiva ni privilegios de `sudo`:

    ```dockerfile
    RUN groupadd --gid 10001 kestrel \
        && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin kestrel
    USER 10001:10001
    ```

  - **Endurecimiento en runtime (`docker-compose.yml` / Kubernetes):**
    - `read_only: true` en el sistema de archivos raíz.
    - `tmpfs` acotado para `/tmp` con `noexec,nosuid,nodev,size=256m`.
    - `cap_drop: [ALL]`.
    - `security_opt: ["no-new-privileges:true"]`.
    - Límites de recursos (`mem_limit`, `cpus`, `pids_limit`) para contener bombas de memoria o procesos.
    - Montar repositorios locales objetivo en modo solo lectura (`:ro`).
    - **Nunca** montar `/var/run/docker.sock` ni credenciales personales del host dentro del contenedor.
    - Política de red *egress*: permitir salida únicamente hacia `api.osv.dev:443` (y hosts Git autorizados si se habilita modo remoto).

---

## 5. Controles de Seguridad Vigentes en el Repositorio

Configuración base ya activa en `pyproject.toml` y `.env.example`:

- **Análisis estático de seguridad (`ruff`):** Regla `S` (`flake8-bandit`) habilitada junto con `E`, `F`, `I`, `B`, `UP`, `N`, `RUF` (excepción `S101` limitada a `tests/**/*.py` para `assert` de pytest).
- **Tipado estricto (`mypy`):** `strict = true`, `warn_unreachable = true`, plugin `pydantic.mypy` sobre Python `3.12`.
- **Valores seguros por defecto (`.env.example`):**
  - `KESTREL_MAX_FILE_SIZE_BYTES=1048576` (1 MiB)
  - `KESTREL_HTTP_TIMEOUT_SECONDS=10.0`
  - `KESTREL_API_HOST=127.0.0.1` (loopback, no `0.0.0.0`)
  - `KESTREL_ENV=development` (debe establecerse `production` en despliegues)
  - `KESTREL_LOG_LEVEL=INFO`
- **Secretos fuera de Git:** `.gitignore` y `.env.example` evitan versionar `.env` con valores reales.

### Lista de Verificación de Seguridad antes de Cada Release

- [ ] `ruff check .` (incluyendo reglas `S`) y `mypy` sin errores.
- [ ] Tests de Path Traversal (`../`, `..\\`, prefijo hermano, byte nulo) en verde.
- [ ] Tests de Symlink escape, symlink roto y symlink loop en verde.
- [ ] Tests de límites DoS (archivo > 1 MiB, binario con `\x00`, exclusión `.git`/`node_modules`/`.venv`) en verde.
- [ ] Suite adversarial de ReDoS ejecutando todas las reglas de `SecretScanner` por debajo del umbral de latencia.
- [ ] Tests de `DependencyAuditor` con `MockTransport` (timeouts, `302` bloqueado, respuesta sobredimensionada, `429`/`503`, `osv_status` explícito).
- [ ] Tests de *no-leakage* garantizando secretos sintéticos completamente redactados en `Finding`, JSON, CLI Rich, `caplog` y API HTTP.
- [ ] Tests de clonado remoto verificando `shell=False`, bloqueo de `file://`/`ext::`/`--upload-pack` y limpieza temporal tras error.
- [ ] (Fase 4) Verificación de contenedor corriendo con UID `10001` (no-root), `read_only`, `cap_drop: [ALL]` y sin vulnerabilidades críticas en imagen base ni lockfile.

---

## 6. Limitaciones Conocidas y Fuera de Alcance

- Kestrel realiza **análisis estático y consulta de dependencias**; no sustituye pruebas dinámicas (DAST), pentesting manual ni monitoreo en tiempo de ejecución.
- La detección por expresiones regulares y entropía conlleva falsos positivos y falsos negativos; no detecta secretos cifrados, fragmentados entre múltiples archivos o generados dinámicamente en runtime.
- Si el operador ejecuta la CLI localmente con privilegios de administrador (`root` / `Administrator`) o expone la API sin autenticación en una red pública, las defensas de privilegio mínimo del sistema operativo quedan neutralizadas.
- La precisión del módulo `DependencyAuditor` depende de la disponibilidad y cobertura de la base de datos pública `OSV.dev`.

---

## 7. Política de Divulgación Responsable

Si descubres una vulnerabilidad de seguridad en **Kestrel** (por ejemplo: bypass de validación de rutas, escape de symlinks, ReDoS en reglas integradas, SSRF, fuga de secretos sin redactar, inyección en clonado remoto o vulnerabilidad en el contenedor oficial):

### Cómo Reportar de Forma Privada

- **NO** abras un *Issue* público, discusión ni *Pull Request* público con detalles explotables mientras la vulnerabilidad no esté mitigada.
- **Canal recomendado:** Utiliza **GitHub Security Advisories (Private Vulnerability Reporting)** en el repositorio oficial de `Anderson-Oloroso/kestrel` (si aún no está habilitado antes de `v1.0.0`, contacta directamente de forma privada con el mantenedor antes de publicar cualquier detalle técnico).
- **Mantenedor:** Henrik Anderson Oloroso Garcia (`Anderson-Oloroso`). *(Nota: el correo registrado en `pyproject.toml`, `anderson-oloroso@users.noreply.github.com`, es la identidad `noreply` de GitHub y no un buzón de correo SMTP directo; se recomienda publicar un buzón de seguridad dedicado o activar GitHub Private Vulnerability Reporting antes del primer release público `v1.0.0`.)*

### Qué Incluir en el Reporte

1. Versión de Kestrel (`git commit` o tag), sistema operativo y versión de Python.
2. Componente afectado y vector (ej. `core` Path Traversal, `SecretScanner` ReDoS, `DependencyAuditor` SSRF, `api` fuga de datos).
3. Pasos mínimos de reproducción o prueba de concepto (PoC) inofensiva usando datos sintéticos.
4. Impacto estimado y sugerencia de mitigación (opcional).

### Compromiso de Respuesta (Objetivos de Buena Fe)

Kestrel es un proyecto mantenido en fase Pre-Alpha (`0.1.0`); se establecen los siguientes tiempos objetivo de mejor esfuerzo:

| Etapa | Objetivo temporal |
| :--- | :--- |
| Acuse de recibo inicial | ≤ **72 horas** |
| Triaje y evaluación de severidad | ≤ **7 días** |
| Mitigación / parche (Crítica) | **7–14 días** |
| Mitigación / parche (Alta) | **30 días** |
| Mitigación / parche (Media) | **60 días** |
| Mitigación / parche (Baja) | **90 días** o siguiente release menor |

Una vez publicado el parche, coordinaremos la divulgación pública (advisory y crédito opcional al investigador en las notas de la versión).

### Versiones Soportadas

| Versión | Estado de soporte de seguridad |
| :--- | :--- |
| `0.1.x` (Pre-Alpha / rama principal) | Soportada (solo último commit / release) |
| Versiones anteriores | No soportadas |

### Safe Harbor (Investigación de Buena Fe)

Agradecemos y protegemos la investigación realizada de buena fe bajo estas condiciones:
- Realiza pruebas únicamente contra instalaciones locales o entornos propios que controles.
- No accedas, alteres ni exfiltres datos de terceros.
- No ejecutes ataques de denegación de servicio ni tráfico masivo contra infraestructura externa (incluida `https://api.osv.dev`).
- Otorga un margen razonable para diagnosticar y corregir el fallo antes de su divulgación pública.
