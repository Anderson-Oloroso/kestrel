# ENTITY — Modelo de Dominio de Kestrel

Este documento define las entidades centrales del dominio de **Kestrel**, sus relaciones y las invariantes que deberán implementarse en `src/kestrel/core/` mediante **Pydantic v2** durante la Fase 1.

---

## Diagrama Entidad-Relación

```mermaid
erDiagram
    ScanTarget ||--|| ScanRun : "es auditado en"
    ScanConfig ||--|| ScanRun : "configura"
    ScanRun ||--o{ Finding : "produce"
    ScanRun ||--|| ScanSummary : "resume"
    ScanRun ||--o{ DependencyPackage : "inventaria"
    DependencyPackage ||--o{ VulnerabilityRef : "presenta"
    Finding }o--o| VulnerabilityRef : "puede referenciar"
    ScanRun ||--o{ ReportArtifact : "genera"
```

---

## Catálogo de Entidades

### 1. `ScanTarget`
Representa el objetivo de auditoría suministrado por la CLI o la API REST.

| Atributo | Tipo | Requerido | Descripción |
| :--- | :--- | :---: | :--- |
| `target_type` | `Literal["local_path", "remote_git"]` | Sí | Tipo de origen a auditar |
| `location` | `str` | Sí | Ruta local normalizada o URL HTTPS del repositorio remoto |
| `git_ref` | `str \| None` | No | Rama, tag o commit específico (solo para repositorios remotos) |
| `exclude_patterns` | `list[str]` | No | Patrones glob adicionales a excluir durante el recorrido |

**Invariantes:**
- Si `target_type == "local_path"`, la ruta debe existir y resolverse dentro de un directorio legible sin traversal malicioso.
- Si `target_type == "remote_git"`, solo se permiten esquemas seguros (`https://`) y URLs validadas antes de invocar clonado superficial (`--depth 1`).

---

### 2. `ScanConfig`
Parámetros de ejecución derivados de `.env` (`.env.example`) y argumentos de CLI/API.

| Atributo | Tipo | Valor por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `env` | `Literal["development", "production", "test"]` | `"development"` | Entorno de ejecución (`KESTREL_ENV`) |
| `max_file_size_bytes` | `int` | `1048576` (1 MiB) | Tamaño máximo por archivo (`KESTREL_MAX_FILE_SIZE_BYTES`) |
| `http_timeout_seconds` | `float` | `10.0` | Timeout para consultas OSV.dev (`KESTREL_HTTP_TIMEOUT_SECONDS`) |
| `enabled_scanners` | `list[ScannerCategory]` | Todos | Subconjunto de escáneres activos |
| `min_severity` | `Severity` | `"info"` | Umbral mínimo de severidad a reportar |
| `fail_on_severity` | `Severity \| None` | `None` | Severidad que dispara código de salida distinto de cero en CI |

---

### 3. `ScanRun`
Agregado raíz que representa una ejecución completa de auditoría.

| Atributo | Tipo | Requerido | Descripción |
| :--- | :--- | :---: | :--- |
| `scan_id` | `UUID` | Sí | Identificador único de la ejecución |
| `kestrel_version` | `str` | Sí | Versión del escáner que ejecutó la auditoría |
| `status` | `Literal["pending", "running", "completed", "failed"]` | Sí | Estado del ciclo de vida del escaneo |
| `target` | `ScanTarget` | Sí | Objetivo auditado |
| `config` | `ScanConfig` | Sí | Configuración aplicada |
| `started_at` | `datetime` (UTC) | Sí | Marca temporal de inicio |
| `finished_at` | `datetime \| None` | No | Marca temporal de finalización |
| `findings` | `list[Finding]` | Sí | Lista inmutable de hallazgos detectados |
| `summary` | `ScanSummary` | Sí | Resumen agregado de métricas y severidades |
| `error_message` | `str \| None` | No | Mensaje estructurado si `status == "failed"` |

---

### 4. `Finding`
Unidad atómica de hallazgo de seguridad detectado por cualquiera de los escáneres.

| Atributo | Tipo | Requerido | Descripción |
| :--- | :--- | :---: | :--- |
| `id` | `str` | Sí | Hash determinista o identificador único del hallazgo |
| `rule_id` | `str` | Sí | Código de regla (ej. `KST-SEC-001`, `KST-DKR-003`, `KST-DEP-001`) |
| `category` | `Literal["secret", "dockerfile", "sensitive_file", "dependency"]` | Sí | Categoría del escáner origen |
| `severity` | `Literal["critical", "high", "medium", "low", "info"]` | Sí | Nivel de severidad normalizado |
| `title` | `str` | Sí | Título corto y accionable |
| `description` | `str` | Sí | Explicación técnica del riesgo |
| `file_path` | `str` | Sí | Ruta relativa al repositorio auditado |
| `line_number` | `int \| None` | No | Número de línea (1-indexado) cuando aplica |
| `snippet_redacted` | `str \| None` | No | Fragmento de contexto con valores secretos enmascarados |
| `remediation` | `str` | Sí | Guía concreta de mitigación |
| `metadata` | `dict[str, str \| int \| float \| bool]` | No | Datos extra estructurados (ej. entropía, CVE, regla) |

**Invariante crítica de seguridad:**
- `snippet_redacted` **nunca** debe almacenar el secreto completo en texto plano; cualquier credencial detectada debe enmascararse conservando como máximo un prefijo/sufijo no comprometido (ej. `ghp_****...****1234`).

---

### 5. `DependencyPackage` y `VulnerabilityRef`
Modelos auxiliares para el analizador de dependencias con **OSV.dev**.

#### `DependencyPackage`
| Atributo | Tipo | Descripción |
| :--- | :--- | :--- |
| `ecosystem` | `str` | Ecosistema OSV (ej. `"PyPI"`, `"npm"`, `"Go"`) |
| `name` | `str` | Nombre normalizado del paquete |
| `version` | `str` | Versión fijada extraída del manifiesto o lockfile |
| `source_file` | `str` | Ruta relativa del archivo donde se declaró (`pyproject.toml`, `requirements.txt`, etc.) |

#### `VulnerabilityRef`
| Atributo | Tipo | Descripción |
| :--- | :--- | :--- |
| `osv_id` | `str` | Identificador oficial en OSV (ej. `GHSA-...`, `PYSEC-...`) |
| `aliases` | `list[str]` | Identificadores relacionados (ej. `CVE-2024-...`) |
| `severity` | `Severity` | Severidad mapeada desde CVSS / base OSV |
| `summary` | `str` | Resumen oficial de la vulnerabilidad |
| `fixed_version` | `str \| None` | Primera versión parcheada sugerida, si existe |
| `reference_url` | `str` | Enlace al aviso en OSV.dev |

---

### 6. `ScanSummary` y `ReportArtifact`

#### `ScanSummary`
| Atributo | Tipo | Descripción |
| :--- | :--- | :--- |
| `total_findings` | `int` | Total de hallazgos registrados |
| `by_severity` | `dict[Severity, int]` | Conteo agrupado por severidad |
| `by_category` | `dict[ScannerCategory, int]` | Conteo agrupado por categoría |
| `files_scanned` | `int` | Número de archivos procesados |
| `files_skipped` | `int` | Archivos omitidos (binarios, exceden tamaño máximo o ignorados) |
| `duration_ms` | `int` | Duración total del escaneo en milisegundos |
| `passed_gate` | `bool` | `False` si se supera `fail_on_severity`, `True` en caso contrario |

#### `ReportArtifact`
| Atributo | Tipo | Descripción |
| :--- | :--- | :--- |
| `format` | `Literal["console", "json", "html"]` | Formato de salida generado |
| `output_path` | `str \| None` | Ruta en disco si fue exportado a archivo |
| `generated_at` | `datetime` (UTC) | Marca temporal de generación |
| `content_sha256` | `str` | Huella SHA-256 del contenido serializado |

---

## Convenciones de Implementación (Pydantic v2)

1. Todos los modelos del núcleo usarán `ConfigDict(frozen=True, extra="forbid")` para garantizar inmutabilidad de hallazgos y rechazo estricto de campos no declarados.
2. Las enumeraciones (`Severity`, `ScannerCategory`, `ScanStatus`) se definirán con `StrEnum` (Python 3.12+) para serialización limpia en JSON, FastAPI y CLI.
3. Toda validación externa (rutas, URLs, límites numéricos) se ejecutará en los modelos de entrada antes de iniciar el orquestador.
