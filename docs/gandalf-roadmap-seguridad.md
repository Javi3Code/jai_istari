---
title: "Roadmap de extensión de seguridad del sistema Istari (Gandalf)"
type: planning
status: plan
language: es
scope: "jai_istari"
date: 2026-12-16
---

# Roadmap de extensión de seguridad — Istari (Gandalf)

> **Este documento es un plan, no una implementación.** Nada de lo descrito como
> extensión está instalado, activo ni verificado en este repositorio. Toda
> capacidad futura se marca `planificado`. No hay instalaciones, red ni uso de
> credenciales en este plan; cada extensión requerirá autorización explícita
> antes de cualquier ejecución.
>
> Identidad: el repositorio es `jai_istari`, el sistema de agentes Istari. Gandalf
> (la puerta de confianza, trust gate) es la parte implementada hoy; Radagast
> (monitorización programada), Saruman (adquisición y cadena de suministro) y los
> Magos Azules (investigación exploratoria) tienen fachada implementada en
> `istari/` con capacidades locales ya cableadas (watch de una pasada de
> Radagast, SBOM offline de Saruman, runner evidence-only de los Magos
> Azules) y módulos diseñados inertes; sus schedulers, tooling de procedencia
> externa y expediciones en vivo siguen planificados.

## 1. Estado actual (línea base verificada)

Lo que Gandalf **es hoy** (la puerta de confianza del sistema Istari), con anclas
verificadas en el código:

- **Protocolo de 9 fases implementado**: búsqueda → verificación vía GitHub API →
  descarga con commit fijado → inspección sin ejecución → escaneo → revisión de
  dependencias → sandbox sin privilegios → pruebas sin secretos → verificación de
  resultados (`harness/deterministic/phases.py:16-26`, orquestado por
  `harness/deterministic/pipeline.py`).
- **Puerta de seguridad determinista**: `harness/gate/security_gate.py`
  (`DeterministicSecurityGate`) con escáneres en `harness/gate/scanners.py` y
  reglas locales auditadas en `harness/gate/rules/` (`semgrep-local.yaml`,
  `gitleaks.toml`). El hallazgo de govulncheck es **advisory**: nunca bloquea.
- **Sandbox**: `harness/deterministic/sandbox.py` — perfil `sandbox-exec`,
  usuario sin privilegios, red denegada, escrituras solo a scratch, límites de
  CPU/RAM/tiempo, entorno desechable.
- **Sanitizador de datos no confiables**: `harness/probabilistic/sanitizer.py`
  (`UntrustedDataSanitizer`) — separación entre instrucciones confiables y datos
  no confiables; el contenido externo nunca se convierte en instrucciones.
- **Flows ejecutables**: `harness/flows/` (`evaluate_repo.py`,
  `normalize_report.py`, `sanitize_evidence.py`).
- **Agents y workflows definidos**: `agents/` (orchestrator, candidate-explorer,
  independent-verifier) y `workflows/` (level-1-research, level-2-execution), en
  markdown vendor-neutral.
- **Herramientas ya cableadas** (puentes verificables en el código):
  - Semgrep, Gitleaks y Trivy — `harness/gate/scanners.py` con reglas locales.
  - SHA-256 — integridad de tarballs y manifiesto de archivos
    (`harness/deterministic/adapters.py`).
  - GitHub API — fases 2 y 3, red restringida a `api.github.com` y
    `codeload.github.com` (`harness/deterministic/adapters.py`, `ALLOWED_HOSTS`).
  - govulncheck — puente advisory offline para dependencias Go
    (`harness/deterministic/adapters.py`, fase 6; advisory-only, nunca bloquea).
  - jq/yq — normalización de reportes de escáneres
    (`harness/flows/normalize_report.py`).
- **Evidencia real de extremo a extremo**: `harness/evidence/first-e2e-flow.md`
  — flujo completo 9/9 fases en PASSED, exit code 0, sobre un repositorio
  externo fijado por commit.

## 2. Brechas verificadas frente al registro de herramientas del skill

Comparación con `.agents/skills/istari/SKILL.md` §5 (registro de
herramientas). Cada elemento de la lista siguiente **no está instalado ni
activo**: todo es `planificado`.

| Categoría | Herramienta | Estado |
| --- | --- | --- |
| Defensa contra prompt injection | LlamaFirewall (pila prioritaria) | `planificado` |
| Defensa contra prompt injection | NeMo Guardrails | `planificado` |
| Defensa contra prompt injection | Lakera Guard | `planificado` |
| Defensa contra prompt injection | Prompt Shields | `planificado` |
| Análisis de código y malware | OSV-Scanner (pila prioritaria) | `planificado` |
| Análisis de código y malware | Socket | `planificado` |
| Análisis de código y malware | YARA | `planificado` |
| Aislamiento y sandbox | Docker / Podman / gVisor / Firecracker (pila prioritaria) / Kata | `planificado` |
| Búsqueda y navegación web | Playwright MCP | `planificado` |
| Búsqueda y navegación web | Firecrawl | `planificado` |
| Búsqueda y navegación web | SURF | `planificado` |
| Gestión de repositorios | GitHub CLI / GitHub MCP Server | `planificado` |
| Integridad y procedencia | Sigstore | `planificado` |
| Integridad y procedencia | SLSA | `planificado` |
| Integridad y procedencia | Syft (SBOM) | `planificado` |
| Integridad y procedencia | Grype | `planificado` |
| Búsqueda web real | Adaptador real de búsqueda/fetch web (hoy no existe; la búsqueda se apoya en la GitHub API) | `planificado` |

Nota: el stack prioritario del skill (LlamaFirewall, Semgrep, OSV-Scanner,
Trivy, Gitleaks, Firecracker, SHA-256) está cubierto hoy solo en su parte
determinista: Semgrep, Trivy, Gitleaks y SHA-256 cableados; LlamaFirewall,
OSV-Scanner y Firecracker pendientes.

## 3. Roadmap de extensión por fases

Orden Proposed; cada fase tiene criterios de salida y puertas de seguridad.
Ninguna fase autoriza instalaciones, red o credenciales por sí misma: cada una
requiere aprobación explícita del humano antes de ejecutar.

### P0 — Claridad de documentación y limpieza de código muerto (`planificado`)

- Objetivo: que la documentación refleje el estado real y no quede código
  muerto que sugiera capacidades inexistentes.
- Alcance: documentos funcionales y de roadmap (este), y eliminación de guardas
  inalcanzables en adaptadores deterministas con su contrato fijado por test.
- Criterios de salida: documentación verificada contra el código; suite de
  tests verde; sin cambios de comportamiento observable.
- Puerta de seguridad: ninguna ejecución de código externo; solo cambios
  internos verificados por tests.

### P1 — Endurecer defensas y evidencia actuales (`planificado`)

- Objetivo: robustecer lo ya cableado antes de añadir superficie nueva.
- Alcance: reglas locales de Semgrep/Gitleaks revisadas y versionadas,
  evidencia de gate más rica (salidas crudas archivadas), límites de sandbox
  verificados por test, y verificación de que el advisory de govulncheck sigue
  sin poder bloquear.
- Criterios de salida: cada defensa actual tiene al menos un test que prueba su
  comportamiento negativo (entrada maliciosa → rechazo o hallazgo advisory).
- Puerta de seguridad: sin nuevas dependencias de red; sin ejecutar código de
  repositorios externos fuera del sandbox existente.

### P2 — Agente piloto de monitorización y defensa programado (`planificado`)

- Objetivo: primer piloto real de un agente programado (ver sección 4); el
  watch local de una pasada de **Radagast** ya está implementado
  (`istari/radagast/watch.py`, CLI `python3 -m istari.radagast watch`); la
  pieza planificada es la programación continua (scheduler/daemon) del piloto
  dentro del sistema Istari.
- Criterios de salida: el piloto corre en schedule, produce evidencia
  determinista advisory, escala a un humano y tiene kill switch probado.
- Puerta de seguridad: solo Nivel 1 (solo lectura), sin red por defecto, sin
  remediación automática salvo allowlist explícita.

### P3 — Detección más amplia y SBOM/procedencia (`planificado`)

- Objetivo: cubrir las brechas de detección y procedencia del registro §5; el
  SBOM offline local de **Saruman** ya está implementado
  (`istari/saruman/sbom.py`); la pieza planificada es la tooling externa de
  procedencia (cosign/Syft/SLSA/GUAC) dentro del sistema Istari.
- Alcance candidato (en este orden, cada uno con su propia autorización):
  OSV-Scanner como advisory complementario a govulncheck; Syft para SBOM y
  Grype para vulnerabilidades sobre SBOM/imágenes; Sigstore/SLSA para verificar
  procedencia de artefactos; YARA para patrones de malware; evaluación de
  LlamaFirewall/NeMo Guardrails/Lakera Guard/Prompt Shields para la capa
  probabilística; evaluación de Socket para paquetes sospechosos.
- Criterios de salida: cada herramienta evaluada produce una conclusión
  documentada (adoptar / descartar) con su evidencia, antes de cualquier
  integración.
- Puerta de seguridad: evaluación primero en sandbox desechable; ninguna
  herramienta se integra al gate bloqueante sin evidencia acumulada.

### P4 — Simulación de ataque autorizada / apoyo red-team (`planificado`)

- Objetivo: apoyo a pruebas ofensivas **solo** bajo autorización explícita;
  el runner de expediciones evidence-only de los **Magos Azules** (Blue
  Wizards) ya está implementado (`istari/blue/runner.py`, egreso cero por
  defecto); la pieza planificada son las expediciones en vivo más allá de los
  dominios concedidos por el operador.
- Condiciones no negociables:
  - Autorización escrita y explícita por campaña, con alcance y objetivos
    nombrados.
  - Sandbox aislado obligatorio; nunca ejecución de código externo fuera de él.
  - Sin objetivos vivos (live targets) sin consentimiento documentado.
  - Aprobación humana antes de cualquier acción disruptiva.
  - Registro de auditoría completo de cada acción.
- Criterios de salida: campaña cerrada con informe de evidencia y lecciones;
  sin acciones fuera de alcance.
- Puerta de seguridad: esta fase no arranca sin las cuatro condiciones
  anteriores verificadas; el kill switch de la sección 5 aplica.

## 4. Piloto P2 en detalle: agente de monitorización y defensa programado

Petición original del usuario: «agent con kron de monitorizacion y defensa por
ej». Diseño del piloto:

- **Programación**: mediante el planificador del sistema — `cron` o `launchd`
  (en macOS, `launchd` con un job de usuario). Wording vendor-neutral: el agente
  en sí no decide su propia ejecución; lo dispara el planificador.
- **Alcance estrecho**: solo el repositorio local y la evidencia del harness
  (`harness/evidence/`, reportes de gate) y señales locales permitidas por
  allowlist explícita (p. ej. cambios en reglas de `harness/gate/rules/`,
  estado de binarios cableados). Nada más.
- **Nivel de confianza**: Nivel 1 — Research. Solo lectura: inspecciona, no
  modifica, no ejecuta código externo, nunca instala.
- **Red**: deshabilitada por defecto. Cualquier necesidad de red futura exige
  autorización explícita y se trata como cambio de alcance, no como ajuste.
- **Hallazgos deterministas → evidencia advisory**: el piloto produce hallazgos
  deterministas (archivados como evidencia con marca de tiempo) que alimentan
  la capa advisory del gate. **Ningún hallazgo del piloto promueve
  automáticamente un bloqueo.**
- **Escalado a humano**: todo hallazgo que requiera acción se presenta a un
  humano con su evidencia; el agente no decide remediaciones.
- **Sin remediación automática** salvo allowlist explícita y escrita de
  acciones concretas (p. ej. «regenerar reporte de normalización»), revisable.
- **Timeouts**: cada ejecución tiene límite de tiempo duro; al excederlo, se
  termina y se registra.
- **Lock de instancia única**: un mecanismo de lock impide dos ejecuciones
  simultáneas (p. ej. lock file con verificación de PID).
- **Log de auditoría**: cada ejecución registra inicio/fin, alcance, hallazgos
  y señal de salida, en un archivo de evidencia append-only.
- **Kill switch**: un comando/flag documentado detiene el job del planificador
  de forma inmediata y deja el sistema en estado de solo lectura; probado antes
  de habilitar el schedule.
- **Formato**: artefactos en markdown + frontmatter, vendor-neutral, sin
  sintaxis atada a un proveedor.

## 5. No-objetivos y criterios de kill

**No-objetivos explícitos de este roadmap:**

- No es un producto de respuesta automática a incidentes.
- No sustituye la revisión humana: toda decisión de bloqueo o remediación es
  humana.
- No persigue cobertura del registro §5 completo: se evalúa y decide caso por
  caso.
- No incluye ofensiva real fuera de la fase P4 y sus condiciones.

**Criterios de kill (detienen la extensión o la fase correspondiente):**

1. Promover un hallazgo advisory a bloqueante **sin evidencia** acumulada.
2. Ejecución de código externo **fuera del sandbox**.
3. Acción ofensiva en vivo **sin autorización** escrita.
4. Acceso a secretos o credenciales en cualquier fase del plan.
5. Instaladores o scripts de repositorios desconocidos (`install.sh`,
   `setup.py`, `npm install`, hooks) ejecutados automáticamente.
6. Runtime sin límite (procesos o jobs sin timeout ni lock).

Cualquiera de estos criterios activados detiene la fase en curso hasta revisión
humana.

## 6. Tabla de decisión

| Capacidad | Valor | Riesgo | Prerequisito | Decisión del dueño |
| --- | --- | --- | --- | --- |
| LlamaFirewall (P3) | Detección de prompt injection en capa probabilística | Dependencia externa nueva; requiere evaluación | P1 verde; sandbox de evaluación | ¿Se autoriza la evaluación en sandbox? |
| OSV-Scanner (P3) | Advisory de dependencias más allá de Go | Solapamiento parcial con govulncheck | Evidencia de govulncheck estable | ¿Adoptar como advisory complementario? |
| Syft + Grype (P3) | SBOM y vulnerabilidades sobre SBOM/imágenes | Superficie nueva de escaneo | Aislamiento definido | ¿Se incluye en P3? |
| Sigstore/SLSA (P3) | Verificación de procedencia de artefactos | Complejidad de verificación | Cadena de evidencia del gate | ¿Prioridad dentro de P3? |
| YARA (P3) | Patrones de malware sobre archivos inspeccionados | Falsos positivos; reglas propias | Reglas auditadas locales | ¿Con qué corpus se evalúan? |
| Docker/Podman/gVisor/Firecracker/Kata (P3) | Aislamiento más fuerte que sandbox-exec | Mayor superficie de configuración | Evaluación comparativa en sandbox | ¿Cuál se evalúa primero? |
| Playwright MCP / Firecrawl / SURF (P3) | Búsqueda y fetch web real | Contenido externo no confiable; red | Sanitizador endurecido (P1) | ¿Se autoriza red en Nivel 1? |
| GitHub CLI / MCP (P3) | Gestión de repositorios desde el agente | Acceso ampliado a la API | Allowlist de operaciones | ¿Qué operaciones se allowlistean? |
| Piloto P2 programado | Monitorización continua de evidencia local | Job desatendido; deriva de alcance | Kill switch y lock probados | ¿Se aprueba el alcance y el schedule? |
| Simulación ofensiva P4 | Apoyo red-team autorizado | Alto: requiere autorización por campaña | Autorización escrita + sandbox + consentimiento | ¿Se abre alguna campaña? |

---

*Documento de planificación. Cualquier capacidad listada como `planificado`
requiere autorización explícita del humano antes de su instalación, activación
o uso. Ninguna métrica, cliente o resultado de este documento es una afirmación
de implementación.*