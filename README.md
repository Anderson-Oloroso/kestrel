# Kestrel

> Escáner de seguridad y auditoría SAST/DevSecOps para repositorios locales y remotos.

**Estado actual:** `v0.1.0` (Pre-Alpha) — **Fase 0: Bootstrap y Documentación Base** (en validación de bootstrap).

---

## Objetivo

**Kestrel** automatiza la detección temprana de riesgos de seguridad en repositorios de código fuente (locales o remotos) antes de que lleguen a producción o se integren en ramas principales. Sus objetivos principales son:

1. **Detección de secretos expuestos:** identificar credenciales, tokens, claves API y cadenas de alta entropía en archivos fuente y de configuración, aplicando redacción segura en reportes.
2. **Auditoría de `Dockerfile`:** detectar malas prácticas comunes (ejecución como `root`, etiquetas `:latest`, exposición innecesaria de puertos o secretos en `ENV`/`ARG`).
3. **Detección de archivos sensibles:** localizar ficheros que no deberían versionarse (`.env`, llaves privadas `.pem`/`.key`, dumps o historiales).
4. **Análisis de dependencias vulnerables:** consultar vulnerabilidades conocidas de forma asíncrona contra la API pública de **OSV.dev** usando `asyncio` y `httpx`.
5. **Doble interfaz de entrega:** CLI enriquecida para desarrolladores y pipelines CI/CD (`Typer` + `Rich`) y API REST con reporte web ligero (`FastAPI` + `Uvicorn` + `Pydantic v2`).

---

## Arquitectura

Kestrel sigue una arquitectura modular desacoplada por responsabilidades: las interfaces (`cli`, `api`) invocan al orquestador (`core`), que coordina la ejecución concurrente de los escáneres (`scanners`) y entrega resultados normalizados a los generadores de salida (`reporters`).

```mermaid
flowchart LR
    CLI["CLI (Typer + Rich)"] --> Core["Orquestador y Modelos (core / Pydantic v2)"]
    API["API REST (FastAPI + Uvicorn)"] --> Core

    Core --> S1["Escáner de Secretos"]
    Core --> S2["Auditor de Dockerfile"]
    Core --> S3["Detector de Archivos Sensibles"]
    Core --> S4["Analizador de Dependencias (httpx -> OSV.dev)"]

    S1 --> Findings["Hallazgos Normalizados (Finding / ScanSummary)"]
    S2 --> Findings
    S3 --> Findings
    S4 --> Findings

    Findings --> R1["Consola Rich"]
    Findings --> R2["Exportador JSON"]
    Findings --> R3["Reporte Web Ligero (HTML)"]
```

---

## Stack Tecnológico

| Capa | Tecnología | Propósito |
| :--- | :--- | :--- |
| **Lenguaje y Gestor** | Python 3.12+ / `uv` / `hatchling` | Entorno moderno, tipado estricto y resolución determinista de dependencias |
| **CLI** | `typer` + `rich` | Interfaz de línea de comandos declarativa con tablas, progreso y colores |
| **API REST y Validación** | `fastapi` + `uvicorn` + `pydantic` v2 | Endpoints REST tipados, validación de contratos y reporte web ligero |
| **Concurrencia y Red** | `asyncio` + `httpx` | Escaneo paralelo y consultas asíncronas a OSV.dev |
| **Calidad y Testing** | `pytest`, `pytest-asyncio`, `ruff`, `mypy` | Pruebas unitarias/integración, linting (incl. reglas `S` Bandit) y tipado `strict` |
| **Infraestructura (Fase 4)** | Docker multi-stage + `docker-compose` + GitHub Actions | Contenerización reproducible y validación continua |

---

## Estructura del Proyecto

```text
kestrel/
├── docs/
│   ├── ARCHITECTURE.md      # Diseño técnico y flujo de componentes
│   ├── DECISIONS.md         # Registro de decisiones de arquitectura (ADR)
│   ├── ENTITY.md            # Modelo de dominio y entidades Pydantic v2
│   ├── ROADMAP.md           # Hoja de ruta por fases (Fase 0 - Fase 4)
│   ├── SECURITY.md          # Modelo de amenazas y políticas de seguridad
│   ├── STACK_TECH.md        # Detalle y justificación del stack técnico
│   └── TASK.md              # Checklist granular de implementación
├── src/
│   └── kestrel/
│       ├── api/             # Aplicación FastAPI, rutas y esquemas HTTP
│       ├── cli/             # Comandos Typer y renderizado Rich
│       ├── core/            # Configuración, modelos de dominio y orquestador
│       ├── reporters/       # Formateadores de salida (consola, JSON, Markdown, HTML)
│       └── scanners/        # Motores de detección SAST/DevSecOps
├── tests/
│   ├── fixtures/            # Repositorios y artefactos sintéticos de prueba
│   ├── integration/         # Pruebas de integración CLI, API y OSV.dev
│   └── unit/                # Pruebas unitarias por módulo
├── .env.example             # Plantilla de variables de entorno (sin secretos)
├── .gitignore               # Exclusiones de entorno, caché y artefactos
├── .python-version          # Versión fijada de Python (3.12)
├── LICENSE                  # Licencia MIT
├── pyproject.toml           # Metadatos, dependencias, ruff, mypy y pytest
└── README.md                # Documentación principal del proyecto
```

---

## Instalación Rápida

Requiere **Python 3.12+** y **[uv](https://docs.astral.sh/uv/)**.

```bash
# 1. Clonar el repositorio
git clone https://github.com/Anderson-Oloroso/kestrel.git
cd kestrel

# 2. Instalar dependencias de ejecución y desarrollo
uv sync

# 3. Preparar variables de entorno locales
cp .env.example .env
```

---

## Ejemplos de Uso Previstos

> [!NOTE]
> Las interfaces CLI y API se implementarán en la **Fase 3**. Los comandos y endpoints siguientes describen la interfaz objetivo definida para el proyecto y aún no están activos en Fase 0.

### CLI (previsto tras Fase 3)

```bash
# Escanear un repositorio local con salida enriquecida en consola
uv run kestrel scan ./ruta/al/repo

# Escanear un repositorio remoto y exportar hallazgos en JSON
uv run kestrel scan https://github.com/org/repo --format json --output report.json

# Fallar en pipeline CI si existen hallazgos de severidad alta o crítica
uv run kestrel scan . --fail-on high
```

### API REST y Reporte Web (previsto tras Fase 3)

```bash
# Levantar servidor FastAPI con Uvicorn
uv run uvicorn kestrel.api.app:app --host 127.0.0.1 --port 8000
```

Endpoints previstos:
- `GET /health` — Estado del servicio y versión activa.
- `POST /api/v1/scan` — Ejecución de auditoría sobre ruta o repositorio objetivo y retorno de `ScanRun` / `ScanSummary`.
- `GET /api/v1/reports/{scan_id}` — Vista de reporte web ligero.

---

## Documentación en `docs/`

| Documento | Propósito |
| :--- | :--- |
| [ENTITY.md](docs/ENTITY.md) | Entidades del dominio, relaciones, tipos e invariantes de seguridad |
| [ROADMAP.md](docs/ROADMAP.md) | Planificación por fases (Fase 0 a Fase 4) y criterios de salida |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Arquitectura lógica, flujo de datos y desacople de módulos |
| [STACK_TECH.md](docs/STACK_TECH.md) | Justificación del stack, herramientas de calidad y configuración |
| [SECURITY.md](docs/SECURITY.md) | Políticas de manejo de secretos, redacción y ejecución segura |
| [DECISIONS.md](docs/DECISIONS.md) | Registro de decisiones técnicas (ADRs) |
| [TASK.md](docs/TASK.md) | Checklist granular de tareas por fase y estado actual |

---

## Calidad y Pruebas

Las reglas de calidad están centralizadas en [pyproject.toml](pyproject.toml):

```bash
# Linter y auditoría estática de reglas de seguridad (ruff + flake8-bandit S)
uv run ruff check .

# Verificación estricta de tipos (mypy --strict + pydantic.mypy)
uv run mypy src

# Ejecución de la suite de pruebas
uv run pytest
```

### Flujo de Trabajo Git

- **Ramas principales:** `main` (código estable) y `develop` (rama de integración).
- **Commits:** formato **Conventional Commits** (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`).

---

## Autoría y Licencia

- **Autor:** Henrik Anderson Oloroso Garcia (`Anderson-Oloroso`)
- **Licencia:** MIT — ver [LICENSE](LICENSE) para más detalles.
