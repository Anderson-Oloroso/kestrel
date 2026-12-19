# TASK — Tablero de Tareas de Kestrel

Checklist granular sincronizado con [ROADMAP.md](ROADMAP.md).  
Convención de estado: `[x]` completado, `[ ]` pendiente.

---

## Fase 0 — Bootstrap y Documentación Base
**Estado de fase:** **Completada**

- [x] **T0.1** Inicializar repositorio Git con soporte para flujo `main` / `develop` y Conventional Commits.
- [x] **T0.2** Configurar `pyproject.toml` con Python 3.12+, `hatchling`, dependencias runtime (`typer`, `rich`, `fastapi`, `uvicorn`, `pydantic`, `httpx`) y dev (`pytest`, `pytest-asyncio`, `ruff`, `mypy`).
- [x] **T0.3** Configurar `.python-version`, `.gitignore`, `.env.example` y `LICENSE` (MIT — Henrik Anderson Oloroso Garcia).
- [x] **T0.4** Crear estructura modular `src/kestrel/{core,scanners,reporters,cli,api}` y `tests/{unit,integration,fixtures}` con `__init__.py` y `tests/unit/test_bootstrap.py`.
- [x] **T0.5** Redactar `README.md` bajo estándar Anderson-Oloroso.
- [x] **T0.6** Redactar documentación rectora en `docs/`: `ENTITY.md`, `ROADMAP.md`, `STACK_TECH.md`, `TASK.md`, `ARCHITECTURE.md`, `SECURITY.md`, `DECISIONS.md`.
- [x] **T0.7** Ejecutar validación final de bootstrap (`uv sync`, `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy src/`, `uv run pytest`) y preparar commits atómicos de Fase 0 en `main`/`develop`.

---

## Fase 1 — Núcleo de Dominio, Configuración y Descubrimiento de Archivos
**Estado de fase:** **Pendiente**

- [ ] **T1.1** Implementar `src/kestrel/core/models.py` con las entidades de [ENTITY.md](ENTITY.md) (`Severity`, `ScannerCategory`, `ScanTarget`, `ScanConfig`, `Finding`, `DependencyPackage`, `VulnerabilityRef`, `ScanSummary`, `ScanRun`, `ReportArtifact`).
- [ ] **T1.2** Implementar `src/kestrel/core/config.py` para cargar y validar variables `KESTREL_*` con valores por defecto seguros.
- [ ] **T1.3** Implementar `src/kestrel/core/redactor.py` para enmascaramiento determinista de credenciales en fragmentos de código.
- [ ] **T1.4** Implementar `src/kestrel/core/walker.py` para recorrido seguro de repositorios locales (límite `KESTREL_MAX_FILE_SIZE_BYTES`, exclusión de binarios/`.git`, protección contra path traversal y symlinks externos).
- [ ] **T1.5** Implementar `src/kestrel/core/repo_loader.py` para clonado superficial controlado (`git clone --depth 1`) de URLs HTTPS validadas en directorio temporal con limpieza garantizada.
- [ ] **T1.6** Implementar `src/kestrel/core/orchestrator.py` y protocolo base de escáneres (`ScannerProtocol`) con ejecución asíncrona y cálculo de `ScanSummary`.
- [ ] **T1.7** Escribir pruebas unitarias en `tests/unit/` para modelos, redactor, walker, loader y orquestador.

---

## Fase 2 — Motores de Escaneo SAST/DevSecOps
**Estado de fase:** **Pendiente**

- [ ] **T2.1** Definir interfaz y registro de reglas en `src/kestrel/scanners/base.py`.
- [ ] **T2.2** Implementar `src/kestrel/scanners/secrets.py` (detección por patrones de alta confianza + entropía de Shannon + redacción obligatoria).
- [ ] **T2.3** Implementar `src/kestrel/scanners/dockerfile.py` (reglas para `USER root`, ausencia de `USER`, tag `:latest`, secretos en `ENV`/`ARG`, `ADD` remoto, pipes inseguros).
- [ ] **T2.4** Implementar `src/kestrel/scanners/sensitive_files.py` (detección de `.env`, `.pem`, `.key`, `.p12`, archivos de credenciales y dumps).
- [ ] **T2.5** Implementar cliente `src/kestrel/scanners/osv_client.py` (`httpx.AsyncClient` con timeout y manejo de errores de red) y `src/kestrel/scanners/dependencies.py` (parsers de `pyproject.toml`, `requirements.txt`, `package.json`).
- [ ] **T2.6** Crear fixtures sintéticos seguros en `tests/fixtures/` y pruebas unitarias por cada escáner (con respuestas mockeadas de OSV.dev).

---

## Fase 3 — Reporteros, CLI Enriquecida y API REST
**Estado de fase:** **Pendiente**

- [ ] **T3.1** Implementar `src/kestrel/reporters/console.py` con `Rich` (tabla por severidad, resumen y recomendaciones).
- [ ] **T3.2** Implementar `src/kestrel/reporters/json_reporter.py`, `src/kestrel/reporters/markdown_reporter.py` y `src/kestrel/reporters/html_reporter.py` (reporte web ligero estático con escape XSS).
- [ ] **T3.3** Implementar `src/kestrel/cli/app.py` con `Typer` (`scan`, `version`, flags `--format`, `--output`, `--min-severity`, `--fail-on`, `--offline`, códigos de salida CI) y registrar `[project.scripts]` en `pyproject.toml`.
- [ ] **T3.4** Implementar `src/kestrel/api/app.py`, rutas (`GET /health`, `POST /api/v1/scan`, `GET /api/v1/reports/{scan_id}`) y esquemas Pydantic v2.
- [ ] **T3.5** Agregar pruebas de integración en `tests/integration/` para CLI (`CliRunner`) y API (`httpx` + `ASGITransport`).
- [ ] **T3.6** Actualizar `README.md` retirando el aviso de comandos previstos una vez operativa la Fase 3.

---

## Fase 4 — Contenerización, CI/CD y Endurecimiento
**Estado de fase:** **Pendiente**

- [ ] **T4.1** Crear `Dockerfile` multi-stage (Python 3.12-slim + `uv`, usuario no-root) y `.dockerignore`.
- [ ] **T4.2** Crear `docker-compose.yml` para el servicio API de Kestrel usando `.env.example` como referencia.
- [ ] **T4.3** Configurar `.github/workflows/ci.yml` (`ruff check .`, `mypy src`, `pytest`, build Docker).
- [ ] **T4.4** Ejecutar auditoría de endurecimiento contra [SECURITY.md](SECURITY.md) (validación de límites, redacción y ausencia de secretos).
- [ ] **T4.5** Preparar release `v0.1.0` mediante merge `develop` -> `main` y actualización final de documentación.

---

## Definición de Done (DoD) para Todas las Tareas

1. `uv run ruff check .` pasa sin advertencias.
2. `uv run mypy src` pasa en modo `strict = true`.
3. `uv run pytest` pasa al 100% con pruebas nuevas para la funcionalidad añadida.
4. No existen credenciales, tokens ni rutas locales privadas en código, fixtures o logs.
5. Los cambios mantienen sincronizados `ROADMAP.md`, `TASK.md` y la documentación afectada en `docs/`.
