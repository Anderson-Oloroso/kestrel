# ROADMAP — Planificación de Entrega de Kestrel

Este documento define las fases de desarrollo de **Kestrel** (`v0.1.0`), sus entregables verificables y el estado actual del proyecto. Está sincronizado de forma estricta con [TASK.md](TASK.md).

---

## Resumen de Estado

| Fase | Nombre | Estado | Objetivo Principal |
| :---: | :--- | :---: | :--- |
| **Fase 0** | Bootstrap y Documentación Base | **Completada** | Estructura base, `pyproject.toml`, calidad inicial y documentación rectora |
| **Fase 1** | Núcleo de Dominio, Configuración y Descubrimiento | **Pendiente** | Modelos Pydantic v2, config `.env`, walker seguro y clonado remoto |
| **Fase 2** | Motores de Escaneo SAST/DevSecOps | **Pendiente** | Secretos, Dockerfile, archivos sensibles y cliente OSV.dev (`httpx`) |
| **Fase 3** | Reporteros, CLI Enriquecida y API REST | **Pendiente** | Reporteros (Rich/JSON/Markdown/HTML), comandos Typer y endpoints FastAPI |
| **Fase 4** | Contenerización, CI/CD y Endurecimiento | **Pendiente** | Docker multi-stage, `docker-compose`, GitHub Actions y release `v0.1.0` |

---

## Detalle por Fases

### Fase 0 — Bootstrap y Documentación Base
**Estado:** Completada.

**Alcance:**
- Inicialización del repositorio Git con ramas `main` (estable) y `develop` (integración) y convención **Conventional Commits**.
- Configuración del paquete Python 3.12+ gestionado con `uv` y `hatchling` en `pyproject.toml` (incluyendo `ruff`, `mypy --strict` y `pytest`).
- Creación de la estructura de paquetes (`src/kestrel/{core,scanners,reporters,cli,api}`) y pruebas (`tests/{unit,integration,fixtures}`).
- Plantilla de configuración `.env.example`, `.gitignore`, `.python-version`, `LICENSE` (MIT) y prueba smoke inicial (`tests/unit/test_bootstrap.py`).
- Redacción de `README.md` y la suite completa de documentación en `docs/` (`ENTITY.md`, `ROADMAP.md`, `ARCHITECTURE.md`, `STACK_TECH.md`, `SECURITY.md`, `DECISIONS.md`, `TASK.md`).

**Criterio de salida (Gate 0):**
- `uv sync`, `uv run ruff check .`, `uv run mypy src` y `uv run pytest` ejecutan sin errores sobre la base inicial.

---

### Fase 1 — Núcleo de Dominio, Configuración y Descubrimiento de Archivos
**Estado:** Pendiente.

**Alcance:**
- Implementación de las entidades definidas en [ENTITY.md](ENTITY.md) usando **Pydantic v2** (`ScanTarget`, `ScanConfig`, `ScanRun`, `Finding`, `DependencyPackage`, `VulnerabilityRef`, `ScanSummary`).
- Cargador tipado de configuración desde variables de entorno (`KESTREL_*`) con valores por defecto seguros.
- Utilidad de redacción/enmascaramiento de secretos reutilizable por todos los escáneres y reporteros.
- Recorredor seguro de sistema de archivos locales (respetando tamaño máximo `KESTREL_MAX_FILE_SIZE_BYTES`, exclusión de binarios, `.git/`, entornos virtuales y protección contra symlinks fuera del root).
- Módulo de obtención de repositorios remotos mediante clonado superficial controlado (`--depth 1`) en directorio temporal aislado con limpieza garantizada.
- Orquestador base asíncrono capaz de ejecutar escáneres registrados mediante interfaz común (`Protocol` / clase base).

**Criterio de salida (Gate 1):**
- Modelos validados con pruebas unitarias de casos límite, redacción verificada y walker probado con fixtures locales.

---

### Fase 2 — Motores de Escaneo SAST/DevSecOps
**Estado:** Pendiente.

**Alcance:**
- **Escáner de Secretos:** reglas de detección por patrones de alta confianza (AWS, GitHub, JWT, claves privadas, tokens genéricos) combinadas con filtro de entropía de Shannon y redacción obligatoria en `snippet_redacted`.
- **Auditor de `Dockerfile`:** detección de malas prácticas (uso de `USER root` o ausencia de `USER` no privilegiado, imágenes base `:latest`, `ADD` remoto sin verificación, secretos en `ENV`/`ARG`, `curl | sh`).
- **Detector de Archivos Sensibles:** identificación por nombre y extensión de archivos riesgosos versionados (`.env`, `.pem`, `.key`, `.p12`, `.kdbx`, credenciales locales, dumps SQL).
- **Analizador de Dependencias (`OSV.dev`):** parsers de manifiestos iniciales (al menos `pyproject.toml`, `requirements.txt`, `package.json`) y cliente HTTP asíncrono (`httpx`) contra la API batch/query de OSV.dev con manejo de reintentos y timeouts.
- Fixtures sintéticos dedicados en `tests/fixtures/` para reproducir hallazgos positivos y negativos sin usar credenciales reales.

**Criterio de salida (Gate 2):**
- Cobertura unitaria de los 4 escáneres con falsos positivos controlados y mocks HTTP deterministas para OSV.dev.

---

### Fase 3 — Reporteros, CLI Enriquecida y API REST
**Estado:** Pendiente.

**Alcance:**
- **Reporteros (`src/kestrel/reporters/`):**
  - Consola enriquecida con `Rich` (resumen ejecutivo, tabla de hallazgos por severidad, panel de recomendaciones).
  - Exportadores `JSON` (alineado con `ScanRun`) y `Markdown` estructurado.
  - Generador de reporte web ligero en `HTML` estático autocontenido (con escape estricto contra XSS).
- **CLI (`src/kestrel/cli/`):**
  - Comando `kestrel scan <target>` con opciones `--format`, `--output`, `--min-severity`, `--fail-on`, `--offline`.
  - Comando `kestrel version` e integración de punto de entrada en `pyproject.toml` (`[project.scripts]`).
  - Códigos de salida semánticos para pipelines CI/CD (`0` limpio/aprobado, `1` hallazgos sobre umbral, `2` error de ejecución/entrada).
- **API REST (`src/kestrel/api/`):**
  - Aplicación `FastAPI` servida con `Uvicorn`.
  - Endpoints: `GET /health`, `POST /api/v1/scan` (validación estricta Pydantic v2 y ejecución asíncrona) y `GET /api/v1/reports/{scan_id}` (JSON o vista HTML ligera en almacenamiento en memoria acotado).
- Pruebas de integración para CLI (`CliRunner`) y API (`httpx.AsyncClient` / `ASGITransport`).

**Criterio de salida (Gate 3):**
- Flujo completo CLI y API funcional extremo a extremo sobre repositorios fixture con pruebas de integración aprobadas.

---

### Fase 4 — Contenerización, CI/CD y Endurecimiento
**Estado:** Pendiente.

**Alcance:**
- `Dockerfile` multi-stage basado en Python 3.12-slim + `uv`, ejecutando bajo usuario no-root.
- `docker-compose.yml` reproducible para levantar la API REST de Kestrel con variables de `.env.example`.
- Workflow de **GitHub Actions** (`.github/workflows/ci.yml`) ejecutando `ruff check`, `mypy src`, `pytest` y validación de build Docker en PRs hacia `develop` y `main`.
- Revisión final contra [SECURITY.md](SECURITY.md) (headers, límites de payload, timeout, sanitización de rutas y reportes).
- Consolidación de documentación final y preparación de tag/release `v0.1.0` en `main`.

**Criterio de salida (Gate 4):**
- Pipeline CI verde, imagen Docker construida y verificada, y documentación 100% consistente con el código entregado.
