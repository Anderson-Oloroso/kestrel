# STACK_TECH — Stack Tecnológico de Kestrel

Este documento detalla las tecnologías seleccionadas para **Kestrel**, las versiones declaradas en [pyproject.toml](../pyproject.toml) y su justificación técnica.

---

## 1. Lenguaje, Runtime y Empaquetado

| Componente | Versión / Especificación | Rol en Kestrel |
| :--- | :--- | :--- |
| **Python** | `>=3.12` (`.python-version`: `3.12`) | Tipado moderno (`StrEnum`, `type` aliases, mejores mensajes de error y rendimiento) |
| **uv** | Gestor de entorno y dependencias | Creación rápida de `.venv`, resolución determinista y ejecución unificada (`uv run`) |
| **Hatchling** | `>=1.25.0` | Build backend PEP 517 limpio configurado para empaquetar `src/kestrel` (`src-layout`) |

**Justificación:** El uso de `src-layout` evita importaciones accidentales desde el directorio raíz durante pruebas y garantiza que `pytest` y `mypy` validen el paquete tal como se distribuye.

---

## 2. Interfaz CLI

| Paquete | Versión mínima | Rol en Kestrel |
| :--- | :--- | :--- |
| **Typer** | `>=0.15.0` | Definición declarativa de comandos y opciones basada en type hints de Python |
| **Rich** | `>=13.9.0` | Tablas de hallazgos, barras de progreso, paneles de resumen y resaltado por severidad |

**Justificación:** Typer aprovecha las anotaciones de tipo ya exigidas por `mypy --strict`, reduciendo código repetitivo; Rich ofrece salida legible en terminal sin sacrificar compatibilidad con pipelines CI (modo sin color/JSON).

---

## 3. API REST, Reporte Web Ligero y Validación

| Paquete | Versión mínima | Rol en Kestrel |
| :--- | :--- | :--- |
| **FastAPI** | `>=0.115.0` | Framework ASGI asíncrono para exponer endpoints de escaneo, salud y reportes HTML ligeros |
| **Uvicorn** | `[standard]>=0.32.0` | Servidor ASGI de alto rendimiento para desarrollo y contenedor productivo |
| **Pydantic** | `>=2.10.0` (v2) | Validación estricta de entradas, modelos inmutables de dominio (`Finding`, `ScanRun`) y esquemas OpenAPI |

**Justificación:** Pydantic v2 unifica los contratos entre `core`, `cli` y `api` con validación en Rust de alto rendimiento y soporte nativo del plugin `pydantic.mypy`.

---

## 4. Concurrencia y Cliente HTTP

| Paquete / Módulo | Versión mínima | Rol en Kestrel |
| :--- | :--- | :--- |
| **asyncio** | Biblioteca estándar 3.12 | Coordinación concurrente de escáneres locales y consultas de red sin hilos pesados |
| **httpx** | `>=0.28.0` | Cliente HTTP asíncrono con timeouts explícitos para consultar la API de **OSV.dev** |

**Justificación:** `httpx` permite compartir la misma librería tanto para peticiones reales hacia OSV.dev como para pruebas de integración asíncronas sobre FastAPI (`ASGITransport`).

---

## 5. Calidad de Código, Tipado y Pruebas

Configuración activa en [pyproject.toml](../pyproject.toml):

| Herramienta | Versión mínima | Configuración clave |
| :--- | :--- | :--- |
| **pytest** | `>=8.3.0` | `testpaths = ["tests"]`, `addopts = "-q"` |
| **pytest-asyncio** | `>=0.24.0` | `asyncio_mode = "auto"` para pruebas de escáneres y cliente OSV.dev |
| **ruff** | `>=0.8.0` | `target-version = "py312"`, `line-length = 100`, reglas `E, F, I, B, UP, N, S, RUF` (`S` incluye chequeos de seguridad estilo Bandit; `S101` exento solo en `tests/`) |
| **mypy** | `>=1.13.0` | `strict = true`, `plugins = ["pydantic.mypy"]`, `warn_unreachable = true` |

**Justificación:** Habilitar `S` (flake8-bandit) en Ruff y `strict = true` en Mypy convierte la propia herramienta de auditoría en un proyecto auditado desde el primer commit.

---

## 6. Infraestructura y CI/CD (Previsto en Fase 4)

- **Docker multi-stage:** imagen final mínima ejecutada con usuario no privilegiado y dependencias instaladas desde lockfile de `uv`.
- **Docker Compose:** orquestación local reproducible del servicio API (`kestrel-api`) con carga controlada de variables de entorno.
- **GitHub Actions CI:** pipeline automatizado sobre PRs a `develop` y `main` ejecutando `ruff`, `mypy`, `pytest` y build de contenedor.

---

## 7. Configuración vía Variables de Entorno

Definidas en [.env.example](../.env.example) (nunca versionar `.env` real):

| Variable | Valor por defecto | Propósito |
| :--- | :--- | :--- |
| `KESTREL_ENV` | `development` | Perfil de ejecución (`development \| production \| test`) |
| `KESTREL_MAX_FILE_SIZE_BYTES` | `1048576` | Límite de lectura por archivo (1 MiB) para evitar agotamiento de memoria |
| `KESTREL_HTTP_TIMEOUT_SECONDS` | `10.0` | Timeout máximo de red en consultas a OSV.dev |
| `KESTREL_API_HOST` | `127.0.0.1` | Host de escucha de Uvicorn |
| `KESTREL_API_PORT` | `8000` | Puerto de escucha de Uvicorn |
| `KESTREL_LOG_LEVEL` | `INFO` | Nivel de verbosidad de logs estructurados |
