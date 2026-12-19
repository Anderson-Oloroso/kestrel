# Arquitectura de Kestrel

> **Versión del documento:** 0.1.0  
> **Stack base:** Python 3.12+, `uv`, `hatchling`, Pydantic v2, `asyncio`, `httpx`, Typer + Rich, FastAPI + Uvicorn.

Kestrel es un escáner **SAST / DevSecOps** diseñado bajo principios de **Arquitectura Limpia** y **SOLID** para analizar repositorios locales y artefactos de infraestructura desde una interfaz CLI orientadas a CI/CD y una API REST ligera.

---

## 1. Principios de Diseño y Fronteras de Capas

La arquitectura separa estrictamente el **núcleo de dominio y orquestación** (`core/`) de los **adaptadores de análisis** (`scanners/`), los **adaptadores de presentación** (`reporters/`) y los **puntos de entrada** (`cli/`, `api/`).

| Principio | Aplicación en Kestrel |
| :--- | :--- |
| **SRP (Responsabilidad Única)** | Cada módulo tiene una única razón de cambio: recorrido seguro de archivos, detección de un vector de riesgo, formateo de salida o exposición HTTP/CLI. |
| **OCP (Abierto/Cerrado)** | El motor `ScanEngine` y el `ScannerRegistry` permiten incorporar nuevos scanners sin modificar el núcleo ni los puntos de entrada. |
| **LSP (Sustitución de Liskov)** | Todo scanner implementa el contrato `BaseScanner` y retorna secuencias homogéneas de `Finding` sin efectos colaterales inesperados. |
| **ISP (Segregación de Interfaces)** | Los scanners solo reciben el contexto mínimo requerido (`ScanContext` / archivo validado) y los reporters solo consumen `ScanReport`. |
| **DIP (Inversión de Dependencias)** | `cli/` y `api/` dependen de abstracciones de `core/`, nunca de implementaciones concretas de `scanners/` o clientes HTTP directos. |

---

## 2. Estructura del Proyecto (`src/kestrel/`)

```text
kestrel/
├── pyproject.toml                 # Gestión de dependencias (uv), Ruff, Mypy strict, Pytest
├── .env.example                   # Variables de entorno documentadas sin secretos
├── docs/
│   ├── ARCHITECTURE.md            # Arquitectura, diagramas y contratos de capas
│   └── DECISIONS.md               # Registro de Decisiones de Arquitectura (ADR-001..ADR-006)
├── src/
│   └── kestrel/
│       ├── __init__.py
│       ├── core/                  # Dominio, validación de rutas, FileWalker, Registry y Motor
│       ├── scanners/              # Implementaciones concretas de BaseScanner
│       ├── reporters/             # Formateadores de salida (Console, JSON, Markdown, HTML)
│       ├── cli/                   # Interfaz CLI con Typer + Rich y códigos de salida CI
│       └── api/                   # API REST con FastAPI + Uvicorn (/health, /api/v1/scan)
└── tests/
    ├── fixtures/                  # Casos sintéticos seguros (secretos falsos, Dockerfiles, manifiestos)
    ├── unit/                      # Pruebas unitarias aisladas por componente
    └── integration/               # Pruebas de extremo a extremo (CLI, API y mocks HTTP)
```

---

## 3. Flujo de Escaneo (Diagrama Mermaid)

El siguiente diagrama ilustra el flujo completo desde la invocación (`cli` o `api`) hasta la generación del reporte final:

```mermaid
flowchart TD
    EntryCLI["CLI: kestrel scan &lt;ruta&gt;"] --> TargetBuild["Construcción de ScanTarget"]
    EntryAPI["API: POST /api/v1/scan"] --> TargetBuild

    TargetBuild --> PathGuard["PathValidator (Anti Path Traversal y Symlinks)"]
    PathGuard -->|Ruta inválida o fuera de raíz| AbortError["Error de validación controlado"]
    PathGuard -->|Raíz segura| FileWalker["AsyncFileWalker (respeta .gitignore y límite de bytes)"]

    FileWalker --> FileStream["Flujo acotado de FileEntry"]
    FileStream --> Registry["ScannerRegistry (descubrimiento y filtrado de scanners)"]

    Registry --> Engine["ScanEngine (orquestación asyncio con Semaphore)"]
    Engine --> S1["SecretScanner (Regex + Entropía de Shannon)"]
    Engine --> S2["DockerfileAuditor (USER root, :latest, ENV/ARG, HEALTHCHECK)"]
    Engine --> S3["DependencyAuditor (Manifiestos -> OSV.dev vía httpx)"]
    Engine --> S4["SensitiveFilesScanner (.env, claves privadas, dumps)"]

    S1 --> Findings["Colección normalizada de Finding"]
    S2 --> Findings
    S3 --> Findings
    S4 --> Findings

    Findings --> Report["ScanReport (Pydantic v2 + métricas y resumen)"]

    Report --> RConsole["ConsoleReporter (Rich)"]
    Report --> RJson["JsonReporter"]
    Report --> RMarkdown["MarkdownReporter"]
    Report --> RHtml["HtmlReporter ligero"]
    Report --> ExitEval["Evaluación de umbral CI (exit 0 / exit 1)"]
    Report --> APIResp["Respuesta HTTP JSON (FastAPI)"]
```

---

## 4. Contratos Arquitectónicos por Capa

### 4.1. Capa `core/` (Dominio y Orquestación)

Es la única capa sin dependencias hacia `scanners/`, `reporters/`, `cli/` o `api/`.

#### Modelos de Dominio (Pydantic v2)
- **`Severity` (`StrEnum`):** Niveles ordenables de criticidad: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`.
- **`Finding` (`BaseModel`, inmutable `frozen=True`):**
  - `id`: identificador determinista o UUID de hallazgo.
  - `rule_id`: código estable de regla (p. ej. `SEC-001`, `DOC-002`, `DEP-001`, `FILE-001`).
  - `scanner`: nombre del scanner emisor.
  - `title`: resumen corto del problema.
  - `description`: explicación técnica accionable.
  - `severity`: instancia de `Severity`.
  - `file_path`: ruta relativa al `ScanTarget` (nunca rutas absolutas del host en reportes públicos si no se solicita).
  - `line_number`: entero `>= 1` opcional.
  - `evidence`: fragmento redactado/enmascarado (nunca exponer secretos en texto plano).
  - `remediation`: recomendación concreta de mitigación.
  - `metadata`: diccionario tipado opcional (CVE/OSV ID, entropía calculada, paquete afectado).
- **`ScanTarget` (`BaseModel`):**
  - `root_path`: ruta raíz validada.
  - `max_file_size_bytes`: límite por archivo (por defecto `1_048_576` = 1 MiB, configurable vía `KESTREL_MAX_FILE_SIZE_BYTES`).
  - `respect_gitignore`: booleano (por defecto `True`).
  - `enabled_scanners`: lista opcional de IDs de scanners a ejecutar.
  - `fail_on`: severidad mínima que dispara error en CI (por defecto `HIGH` o `CRITICAL` según perfil).
- **`ScanReport` (`BaseModel`):**
  - `target`: referencia sanitizada al objetivo escaneado.
  - `started_at` / `finished_at` / `duration_ms`: telemetría temporal UTC.
  - `scanned_files_count` / `skipped_files_count`: conteo de archivos procesados y omitidos.
  - `findings`: lista ordenada por severidad descendente y ruta.
  - `summary`: conteo agregado por `Severity`.
  - `errors`: errores no fatales por scanner o archivo (degradación elegante).

#### Seguridad en Rutas y Recorrido Asíncrono (`PathValidator` y `AsyncFileWalker`)
- **Protección Anti Path Traversal:**
  - Toda ruta de entrada se resuelve con `Path.resolve(strict=True)` y se verifica mediante `candidate.is_relative_to(root_resolved)`.
  - Enlaces simbólicos (`is_symlink()`) que apunten fuera del directorio raíz son rechazados explícitamente.
  - Los endpoints API restringen los escaneos a directorios explícitamente permitidos por configuración del servidor cuando aplique.
- **Recorrido Asíncrono y Límites de Recursos:**
  - Ejecución no bloqueante de operaciones de I/O sobre disco (uso de `asyncio.to_thread` para lectura de directorio/archivos cuando no haya I/O nativo asíncrono) con control de concurrencia acotado.
  - Exclusión automática de `.git/`, entornos virtuales, binarios detectados por bytes nulos y archivos que excedan `KESTREL_MAX_FILE_SIZE_BYTES`.
  - Interpretación de reglas `.gitignore` para evitar ruido y falsos positivos en artefactos generados.

#### Contrato `BaseScanner` y `ScannerRegistry`
```python
from typing import Protocol, runtime_checkable
from kestrel.core.models import Finding, ScanContext


@runtime_checkable
class BaseScanner(Protocol):
    """Contrato extensible que todo detector SAST debe satisfacer."""

    @property
    def name(self) -> str: ...

    @property
    def supported_patterns(self) -> tuple[str, ...]: ...

    def supports(self, context: ScanContext) -> bool:
        """Indica si el archivo o manifiesto aplica para este scanner."""
        ...

    async def scan(self, context: ScanContext) -> list[Finding]:
        """Ejecuta el análisis asíncrono y retorna hallazgos normalizados."""
        ...
```
- **`ScannerRegistry`:** Mantiene un registro desacoplado de instancias o factorías de `BaseScanner`. Permite registrar scanners integrados al arranque y extensiones externas sin tocar el motor (`ScanEngine`).
- **`ScanEngine`:** Coordina la ejecución concurrente con `asyncio.TaskGroup` o `asyncio.gather(..., return_exceptions=True)` acotada por un `asyncio.Semaphore`, aislando fallos individuales de red o parseo para no abortar el escaneo completo.

---

### 4.2. Capa `scanners/` (Detectores Especializados)

Cada scanner vive en su propio módulo e implementa `BaseScanner`:

1. **`SecretScanner`:**
   - Combina expresiones regulares curadas de alta precisión (tokens AWS, GitHub, claves privadas PEM, JWTs, cadenas de conexión con credenciales) con análisis de **entropía de Shannon** sobre literales candidatos para detectar secretos de formato no estándar.
   - Enmascara automáticamente la evidencia en `Finding.evidence` (p. ej. mostrando solo primeros/últimos caracteres).
2. **`DockerfileAuditor`:**
   - Analiza archivos `Dockerfile` y `Dockerfile.*`:
     - Ejecución como usuario `root` (ausencia de directiva `USER` no privilegiada o `USER 0` / `USER root`).
     - Uso de etiquetas mutables `:latest` o imágenes base sin etiqueta explícita en `FROM`.
     - Posibles secretos o contraseñas en instrucciones `ENV` y `ARG`.
     - Ausencia de instrucción `HEALTHCHECK` en la etapa final.
3. **`DependencyAuditor`:**
   - Parsea manifiestos `requirements.txt`, `pyproject.toml` y `package.json` extrayendo nombre, ecosistema (`PyPI` / `npm`) y versión fijada.
   - Consulta de forma asíncrona la API pública de **OSV.dev** (`/v1/query` o `/v1/querybatch`) usando un cliente `httpx.AsyncClient` inyectado o reutilizado con `timeout=KESTREL_HTTP_TIMEOUT_SECONDS` y límite de concurrencia.
   - Convierte vulnerabilidades reportadas en `Finding` con enlaces e IDs (`CVE` / `GHSA` / `PYSEC`).
4. **`SensitiveFilesScanner`:**
   - Detecta archivos que no deberían residir versionados o expuestos en el repositorio: `.env`, `.env.local`, claves `.pem`, `.key`, `.p12`, `.pfx`, archivos `id_rsa`, configuraciones `kubeconfig`, dumps `.sql` o historiales sensibles.

---

### 4.3. Capa `reporters/` (Adaptadores de Salida)

Todos implementan un contrato común `BaseReporter` (`render(report: ScanReport) -> str`):

| Reporter | Formato | Uso Principal |
| :--- | :--- | :--- |
| **`ConsoleReporter`** | Rich (tablas, badges de severidad, paneles) | Lectura humana inmediata en terminal local o logs CI. |
| **`JsonReporter`** | JSON estructurado (serialización nativa Pydantic v2) | Consumo automatizado por pipelines, SIEM o dashboards. |
| **`MarkdownReporter`** | GFM con resumen ejecutivo y tabla de hallazgos | Comentarios en Pull Requests, wikis o documentación. |
| **`HtmlReporter`** | HTML5 ligero autocontenido (sin CDN externos) | Evidencia de auditoría compartible y archivable. |

> **Regla de seguridad en `HtmlReporter`:** Todo campo proveniente del código analizado (`file_path`, `evidence`, `title`) debe escaparse con `html.escape()` para prevenir XSS almacenado en reportes.

---

### 4.4. Capa `cli/` (Typer + Rich)

- Expone el comando principal `kestrel scan <ruta>`.
- Opciones clave previstas:
  - `--format` (`console` | `json` | `markdown` | `html`)
  - `--output` (ruta de exportación opcional validada)
  - `--fail-on` (`critical` | `high` | `medium` | `low`)
  - `--scanners` (filtro selectivo de scanners)
  - `--no-gitignore` / `--max-size`
- **Semántica de códigos de salida para CI/CD:**
  - `0`: Escaneo completado sin hallazgos que igualen o superen `--fail-on`.
  - `1`: Escaneo completado con al menos un hallazgo `>= fail_on`.
  - `2`: Error de entrada/validación (ruta inexistente, violación anti Path Traversal, parámetros inválidos).

---

### 4.5. Capa `api/` (FastAPI + Uvicorn)

Expone capacidades de Kestrel como microservicio asíncrono ligero:

- **`GET /health`:** Endpoint de liveness/readiness; devuelve estado del servicio, versión y scanners registrados.
- **`POST /api/v1/scan`:** Recibe payload validado con Pydantic v2 (ruta permitida u opciones de escaneo), invoca a `ScanEngine` de forma asíncrona y retorna `ScanReport` serializado en JSON con códigos HTTP semánticos (`200`, `400`/`422` ante rutas inválidas o intentos de traversal, `504` ante timeouts externos).

---

## 5. Secuencia de Concurrencia y Manejo de Fallos

```mermaid
sequenceDiagram
    participant Caller as CLI / FastAPI
    participant Guard as PathValidator
    participant Walker as AsyncFileWalker
    participant Engine as ScanEngine
    participant Sem as asyncio.Semaphore
    participant OSV as OSV.dev API (httpx)

    Caller->>Guard: validate_root(target_path)
    Guard-->>Caller: resolved_root
    Caller->>Walker: walk(resolved_root)
    Walker-->>Engine: list[FileEntry]
    Engine->>Sem: acquire() por tarea
    par Scanners locales (CPU/IO)
        Engine->>Engine: SecretScanner / DockerfileAuditor / SensitiveFiles
    and Scanner remoto (IO red)
        Engine->>OSV: POST /v1/querybatch (timeout acotado)
        OSV-->>Engine: Vulnerabilidades JSON / Timeout controlado
    end
    Sem-->>Engine: release()
    Engine-->>Caller: ScanReport (con findings + errors no fatales)
```

---

## 6. Calidad Estática y Controles de Ingeniería

De acuerdo con `pyproject.toml`, el código debe cumplir en todo momento:
1. **Tipado estricto:** `mypy --strict` con plugin `pydantic.mypy` y `warn_unreachable = true`.
2. **Linting y seguridad estática:** `ruff` con reglas `E`, `F`, `I`, `B`, `UP`, `N`, `S` (Bandit) y `RUF`.
3. **Pruebas automatizadas:** `pytest` + `pytest-asyncio` (`asyncio_mode = "auto"`) cubriendo casos unitarios, fixtures sintéticos (sin credenciales reales) e integración con mocks HTTP (`httpx.MockTransport`).
