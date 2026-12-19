# Registro de Decisiones de Arquitectura (ADR) — Kestrel

Este documento registra las decisiones arquitectónicas clave del proyecto **Kestrel** (escáner SAST/DevSecOps en Python 3.12+), siguiendo el formato ADR (*Architecture Decision Record*).

---

## Índice de Decisiones

| ID | Título | Estado |
| :--- | :--- | :--- |
| [ADR-001](#adr-001-gestión-de-paquetes-con-uv-y-layout-src) | Gestión de paquetes con `uv` y layout `src/` | Aceptado |
| [ADR-002](#adr-002-pydantic-v2-para-modelos-de-dominio-y-contratos) | Pydantic v2 para modelos de dominio y contratos | Aceptado |
| [ADR-003](#adr-003-interfaz-basescanner-extensible-bajo-ocp-y-dip) | Interfaz `BaseScanner` extensible bajo OCP y DIP | Aceptado |
| [ADR-004](#adr-004-httpx--asyncio-para-osvdev-con-timeouts-y-concurrencia-acotada) | `httpx` + `asyncio` para OSV.dev con timeouts y concurrencia acotada | Aceptado |
| [ADR-005](#adr-005-typer--rich-frente-a-argparse-para-la-cli) | Typer + Rich frente a `argparse` para la CLI | Aceptado |
| [ADR-006](#adr-006-fastapi--uvicorn-para-api-rest-ligera) | FastAPI + Uvicorn para API REST ligera | Aceptado |

---

## ADR-001: Gestión de paquetes con `uv` y layout `src/`

- **Estado:** Aceptado  
- **Fecha:** 2026-12-19

### Contexto
Kestrel requiere compilación determinista de dependencias, soporte nativo para Python 3.12+, aislamiento limpio entre el paquete distribuible y las pruebas (`tests/`), y tiempos rápidos de instalación tanto en máquinas locales como en pipelines de CI/CD.

### Decisión
Adoptar **`uv`** como gestor de entornos y dependencias junto con **`hatchling`** como backend de empaquetado (`pyproject.toml`) y un layout estándar **`src/kestrel/`**.

### Alternativas Consideradas
1. **`pip` + `venv` + `requirements.txt`:** Carece de lockfile determinista universal y resolución rápida nativa, dificultando separar grupos `dev` de producción sin archivos adicionales.
2. **`poetry`:** Funcional, pero más lento en resolución que `uv` y con mayor sobrecarga de configuración frente al estándar PEP 621 / `[dependency-groups]`.
3. **Layout plano (`kestrel/` en la raíz):** Expone el código fuente directamente en `sys.path` durante `pytest`, pudiendo ocultar errores de empaquetado o importación.

### Consecuencias
- **Positivas:** Instalación y sincronización de entorno en segundos (`uv sync`), lockfile reproducible (`uv.lock`), y garantía de que `pytest` prueba el paquete instalado desde `src/kestrel/` con `mypy_path = "src"`.
- **Negativas / Trade-offs:** Requiere que los colaboradores y runners CI tengan `uv` disponible (aunque `pyproject.toml` sigue siendo estándar PEP 621 compatible con cualquier frontend PEP 517).

---

## ADR-002: Pydantic v2 para modelos de dominio y contratos

- **Estado:** Aceptado  
- **Fecha:** 2026-12-19

### Contexto
Kestrel intercambia estructuras ricas (`Severity`, `Finding`, `ScanTarget`, `ScanReport`) entre `core/`, `scanners/`, `reporters/`, `cli/` y `api/`. Se necesita validación estricta en tiempo de ejecución, inmutabilidad en hallazgos, tipado estático compatible con `mypy --strict` y serialización JSON directa y veloz.

### Decisión
Utilizar **Pydantic v2** (`pydantic>=2.10.0`) con el plugin `pydantic.mypy` habilitado para todos los modelos de dominio y esquemas de entrada/salida.

### Alternativas Consideradas
1. **`dataclasses` de biblioteca estándar:** Ligeras y sin dependencias, pero obligan a implementar manualmente validación de rangos, serialización JSON/ISO-8601, coerción segura y esquemas OpenAPI para la API.
2. **`attrs` + `cattrs`:** Muy capaz, pero duplica validación frente a FastAPI (que ya integra Pydantic v2 de forma nativa).

### Consecuencias
- **Positivas:** Validación automática de contratos en fronteras (CLI, API y resultados de scanners), generación gratuita de esquemas OpenAPI en FastAPI, modelos inmutables (`frozen=True`) para `Finding`, y serialización directa en `JsonReporter` (`model_dump_json()`).
- **Negativas / Trade-offs:** Añade una dependencia externa en `core/`, mitigada por ser ya núcleo del ecosistema FastAPI y contar con núcleo compilado en Rust (`pydantic-core`) de bajo overhead.

---

## ADR-003: Interfaz `BaseScanner` extensible bajo OCP y DIP

- **Estado:** Aceptado  
- **Fecha:** 2026-12-19

### Contexto
El valor de un escáner SAST depende de poder añadir nuevos detectores (secretos, Dockerfiles, dependencias, archivos sensibles y futuras reglas como Terraform o GitHub Actions) sin modificar el motor de orquestación (`ScanEngine`), la CLI ni la API.

### Decisión
Definir un contrato explícito **`BaseScanner`** (basado en `typing.Protocol` / `ABC`) dentro de `core/` junto con un **`ScannerRegistry`** desacoplado. `ScanEngine` depende únicamente de `BaseScanner` (**DIP**) y opera sobre cualquier scanner registrado (**OCP**).

### Alternativas Consideradas
1. **Funciones sueltas orquestadas por condicionales en `ScanEngine`:** Rompe OCP/SRP; cada nuevo detector obliga a editar el motor y acopla los puntos de entrada a detalles de implementación.
2. **Sistema de plugins dinámico complejo vía `importlib.metadata` desde el día 1:** Sobreingeniería inicial para el alcance v0.1.0, aunque el diseño con `ScannerRegistry` deja el camino abierto para añadir descubrimiento por `entry_points` en el futuro sin romper el contrato.

### Consecuencias
- **Positivas:** Alta testabilidad (fácil inyectar *fakes* o *mocks* de `BaseScanner` en `ScanEngine`), aislamiento de fallos por scanner y extensión limpia agregando un módulo en `scanners/` y registrándolo.
- **Negativas / Trade-offs:** Exige mantener disciplina en el contrato `ScanContext` -> `list[Finding]` para no filtrar detalles específicos de un scanner hacia `core/`.

---

## ADR-004: `httpx` + `asyncio` para OSV.dev con timeouts y concurrencia acotada

- **Estado:** Aceptado  
- **Fecha:** 2026-12-19

### Contexto
`DependencyAuditor` debe consultar vulnerabilidades conocidas contra la API de **OSV.dev** para múltiples dependencias declaradas en `requirements.txt`, `pyproject.toml` y `package.json`. Hacer peticiones secuenciales bloquea el escaneo; lanzar cientos de peticiones sin control puede saturar sockets, disparar *rate limits* o colgar pipelines CI ante fallos de red.

### Decisión
Emplear **`httpx.AsyncClient`** sobre **`asyncio`** con:
1. **Timeouts explícitos** (`KESTREL_HTTP_TIMEOUT_SECONDS`, por defecto `10.0s`) en conexión y lectura.
2. **Concurrencia acotada** mediante `asyncio.Semaphore` y uso preferente de consultas por lote (`/v1/querybatch`) cuando existan múltiples paquetes.
3. **Inyección de dependencias del cliente/transporte HTTP** en `DependencyAuditor` para habilitar pruebas deterministas sin red con `httpx.MockTransport`.
4. **Degradación elegante:** Un timeout o error HTTP de OSV.dev se registra en `ScanReport.errors` sin invalidar los hallazgos locales de otros scanners.

### Alternativas Consideradas
1. **`requests` síncrono:** Bloquea el *event loop* de FastAPI y de los demás scanners concurrentes, o requiere hilos adicionales.
2. **`aiohttp`:** Excelente rendimiento, pero `httpx` ofrece una API moderna más cercana a `requests`, soporte nativo de `MockTransport` para tests y compatibilidad directa con `TestClient` de FastAPI/Starlette.

### Consecuencias
- **Positivas:** Escaneos de dependencias rápidos y no bloqueantes, tolerancia a fallos de conectividad en CI/CD y suite de tests 100% offline y determinista.
- **Negativas / Trade-offs:** En entornos *air-gapped* (sin acceso a internet), `DependencyAuditor` no podrá resolver vulnerabilidades remotas y deberá reportar advertencia controlada o deshabilitarse vía `--scanners`.

---

## ADR-005: Typer + Rich frente a `argparse` para la CLI

- **Estado:** Aceptado  
- **Fecha:** 2026-12-19

### Contexto
La interfaz principal de Kestrel para desarrolladores y pipelines CI/CD es `kestrel scan <ruta>`. Se busca una experiencia clara, autodescriptiva, con validación de argumentos basada en *type hints* y salida visual legible en terminal sin sacrificar salidas estructuradas (`json`, `markdown`, `html`).

### Decisión
Implementar la CLI con **Typer** (`typer>=0.15.0`) combinado con **Rich** (`rich>=13.9.0`) para el `ConsoleReporter`, manteniendo la lógica de negocio completamente fuera de `cli/` (delegada en `core/`).

### Alternativas Consideradas
1. **`argparse` (stdlib):** Cero dependencias externas, pero verboso para subcomandos, autocompletado, validación tipada y formato de ayuda enriquecido.
2. **`click` directo:** Potente (Typer se apoya en Click), pero más repetitivo al duplicar anotaciones de tipos y definiciones de opciones.

### Consecuencias
- **Positivas:** Código CLI conciso y coherente con el tipado estricto de Python 3.12+, excelente legibilidad de hallazgos en terminal mediante tablas y códigos de color semánticos de Rich, y pruebas sencillas con `typer.testing.CliRunner`.
- **Negativas / Trade-offs:** Dependencia de terceros para la capa CLI; el impacto es mínimo porque la capa `cli/` es un adaptador delgado y reemplazable.

---

## ADR-006: FastAPI + Uvicorn para API REST ligera

- **Estado:** Aceptado  
- **Fecha:** 2026-12-19

### Contexto
Además de la ejecución en CLI, Kestrel contempla su integración en flujos automatizados y servicios internos mediante endpoints HTTP (`/health` y `/api/v1/scan`) que ejecuten escaneos asíncronos y devuelvan reportes estructurados.

### Decisión
Exponer la capa HTTP con **FastAPI** (`fastapi>=0.115.0`) y **Uvicorn** (`uvicorn[standard]>=0.32.0`), reutilizando directamente los modelos Pydantic v2 de `core/` y la ejecución asíncrona nativa de `ScanEngine`.

### Alternativas Consideradas
1. **Flask:** Orientado originalmente a WSGI síncrono; carece de validación nativa con Pydantic v2 y generación automática de OpenAPI sin extensiones de terceros.
2. **Litestar:** Alternativa sólida y moderna, pero FastAPI ofrece mayor familiaridad en el ecosistema Python, madurez documental y alineación directa con Pydantic v2.

### Consecuencias
- **Positivas:** Cero traducción manual de DTOs (FastAPI consume y serializa `ScanTarget` y `ScanReport`), soporte asíncrono nativo compatible con `httpx` y `AsyncFileWalker`, y documentación OpenAPI automática para integraciones.
- **Negativas / Trade-offs:** Exponer un endpoint `/api/v1/scan` que recibe rutas de sistema de archivos introduce superficie de ataque (Path Traversal / DoS por archivos grandes), lo cual hace obligatorio aplicar `PathValidator` y límites estrictos (`KESTREL_MAX_FILE_SIZE_BYTES`) antes de iniciar cualquier escaneo.
