---
title: "Capacidades por mago del sistema Istari — qué debe disponer cada uno"
type: reference
status: reference
language: es
scope: "jai_istari"
date: 2026-12-17
---

# Capacidades por mago — Istari

> Documento humano en español. Define **qué debe disponer cada mago** del sistema
> Istari (Bombadil, Gandalf, Radagast, Saruman, Magos Azules) y la magia compartida
> `common`, marcando de forma veraz qué está implementado hoy y qué no.
>
> Convenciones de estado (obligatorias en todo el documento):
>
> - `implementado` — existe y está cableado en el código de este repositorio;
>   cada afirmación lleva su ancla verificable (`verified`).
> - `planificado` — extensión futura registrada en el roadmap o en el registro
>   de investigación; **no existe, no está instalada ni activa**.
> - `diseñado` — pieza de diseño ya fijada por decisión de esta iteración pero
>   **inerte por defecto**: deshabilitada, sin activación del operador, sin
>   autoridad. Nunca se marca `activo`.
>
> Etiquetas de evidencia: `documented` (el proyecto/vendor lo declara),
> `verified` (comprobado en este repositorio), `inferred` (razonamiento propio).
> Sin métricas inventadas: ningún número de este documento es una medición
> propia salvo las anclas de código citadas.
>
> Referencias: `docs/gandalf-funcionalidad.md` (qué es hoy),
> `docs/gandalf-roadmap-seguridad.md` (roadmap), `docs/istari-herramientas.md`
> (plan de herramientas), `odd/tasks/istari-capability-manifests.md` (spec de
> esta iteración) y el manifest de agente `agents/wizard-capabilities.md`.

## 0. Regla transversal de concesiones

Las concesiones de capacidad (red, escritura, ejecución, herramientas) se
declaran en configuración que **el propio agente no puede escribir ni ampliar**
(`documented`, alineado con OWASP AI Agent Security Cheat Sheet y MCP Tools
spec, registradas en la entrada L2 de la spec). La política de concesiones
compartida vive en `istari/common/capabilities.py` — **`diseñado`** según el
manifest canónico `agents/wizard-capabilities.md § common — shared magic`
(módulo existente y probado, exportado por `istari/common/`, sin política
cargada por defecto; ver sección 6). Concesiones por herramienta, niveles de
riesgo, allowlists, requisitos de aprobación y **fallo cerrado ante herramientas
desconocidas**. Ningún mago puede ampliar sus propias concesiones en tiempo de
ejecución; cualquier ampliación es un cambio de alcance que requiere decisión
humana.

---

## Bombadil — el señor del dominio

Estado: **`diseñado`**, inerte por defecto. Raíz soberana del canon, fijada
por la decisión canónica del manifest `agents/wizard-capabilities.md
§ bombadil — the master of the domain`.

### Qué es

Tom Bombadil es la **raíz soberana del dominio**: señor de su tierra,
intocado por contenido no confiable, y portador solo de las concesiones
permanentes declaradas en configuración que el propio agente no puede
escribir. Nunca emite un veredicto allow/deny — la puerta determinista de
Gandalf sigue siendo la única autoridad allow/deny — y nunca amplía sus
propias concesiones: toda ampliación permanece como decisión de alcance
humana.

### Ancla de código (`diseñado`, inerte, `verified`)

- `istari/bombadil/domain_root.py` (`DomainRootError`, `StandingGrant`,
  `DomainRoot`, `evaluate_grant_request`, `describe`) — módulo puro, sin
  E/S, sin red, sin ejecución: chequeo de concesiones **deny-only** y
  **fail-closed** que reporta `in_domain`, `widens` y
  `human_authorization_required`, **nunca un veredicto de seguridad
  allow/deny**. Sin consumidor cableado en ninguna ruta de ejecución: un
  módulo exportado y probado sin consumidor es `diseñado`, nunca
  `implementado`. Pruebas: `tests/test_istari_bombadil.py`.
- `istari/__init__.py` exporta `ROOT = "bombadil"`; la tupla `WIZARDS` no
  cambia: Bombadil es la raíz, no una voz.

### No-objetivos

- Nunca decide allow/deny ni sustituye al gate determinista.
- Nunca amplía concesiones permanentes en tiempo de ejecución.
- No es una autoridad sobre los otros magos. El canon es un soberano,
  cuatro voces y un conductor, en este orden: bombadil → gandalf →
  radagast → saruman → blue → common → designed connector.

---

## 1. Gandalf — la puerta de confianza (trust gate)

### 1.1 Capacidad implementada hoy (`implementado`, `verified`)

- **Puerta de seguridad determinista**: `harness/gate/security_gate.py`
  (`DeterministicSecurityGate`, `evaluate_gate`). Decisión allow/deny por
  política determinista auditable; sin modelo ni detector probabilístico en la
  decisión. Reglas de bloqueo: manifiesto SHA-256 ausente o con discrepancias,
  install scripts/hooks/binarios/symlinks/path traversal, escaneo fallido,
  secretos, Semgrep ERROR, Trivy HIGH/CRITICAL, evidencia malformada.
- **Escáneres cableados**: Semgrep, Gitleaks y Trivy
  (`harness/gate/scanners.py`) con reglas locales auditadas
  (`harness/gate/rules/semgrep-local.yaml`, `gitleaks.toml`), redacción de
  secretos, timeouts y skips explícitos. Un escaneo no disponible se registra
  como skip, nunca como limpio.
- **Integridad SHA-256**: `harness/gate/integrity.py` (tarballs y manifiestos).
- **Heurísticas advisory**: `harness/gate/heuristics.py` (`analyze_text`) —
  patrones probables de inyección de prompt como metadato advisory. **Nunca
  cambian el veredicto**; el gate determinista no las consume intencionadamente.
- **Govulncheck advisory-only** (fase 6): binario y base de datos local por el
  operador (`GOVULNCHECK_BIN`, `GOVULNCHECK_DB_DIR`), offline, allowlist estricta
  de argv; nunca bloquea.
- **Fachada de importación**: `istari/gandalf/` reexporta los callables del
  harness sin reimplementar nada.

### 1.2 Capacidad requerida (lo que debe disponer)

- Ser la **única autoridad** de decisión allow/deny del sistema; ningún otro
  mago, detector ni modelo decide.
- Consumir evidencia de escaneo e integridad y producirla de forma reproducible.
- Recibir apoyo de razonamiento externo **solo** como datos no confiables
  (conector abliterated, sección 5), sin autoridad sobre el veredicto.

### 1.3 Elementos planificados/diseñados

- LlamaFirewall como capa probabilística adicional — `planificado`
  (`documented`; disponibilidad offline de sus modelos sin confirmar).
- NeMo Guardrails, Lakera Guard, Prompt Shields — `planificado`.
- Suite local de regresión/red-team (AgentDojo, Garak, promptfoo, PyRIT) —
  `planificado`.
- CaMeL como referencia de diseño para el sanitizador — `planificado`
  (artefacto de investigación, no dependencia).
- Conector LLM abliterated para apoyo de razonamiento — `diseñado` (sección 5).

### 1.4 Concesiones de herramientas (solo lectura vs escritura)

- **Solo lectura** sobre el árbol evaluado: escáneres, SHA-256, inspección.
- **Escritura** únicamente en rutas de evidencia/reportes (`harness/evidence/`,
  JSON de gate), nunca en el código evaluado.
- Red: ninguna en la puerta; la adquisición (red restringida a
  `api.github.com`/`codeload.github.com`) pertenece al pipeline de Saruman.

### 1.5 Señales consumidas

- Salidas JSON de Semgrep/Gitleaks/Trivy; manifiesto SHA-256 de inspección;
  inventario de inspección (install scripts, hooks, binarios, symlinks);
  manifiestos de dependencias; hallazgos advisory (metadato, nunca señal de
  bloqueo); salida advisory de govulncheck.

### 1.6 Evidencia producida

- `GateDecision`/`GateEvidence` con `allow`, `reasons` y notas; resultados de
  escaneo con redacción; evidencia end-to-end registrada
  (`harness/evidence/first-e2e-flow.md` / `.json`).

### 1.7 Regla de escalada

- La decisión es determinista y auditable; **todo cambio de la política de
  bloqueo es decisión humana**. Los hallazgos advisory se registran y escalan
  como metadato; promover uno a bloqueante sin evidencia acumulada es criterio
  de kill del roadmap.

### 1.8 No-objetivos explícitos

- Nunca decide con detección probabilística o de modelo.
- Nunca convierte contenido recuperado en instrucciones.
- No hace ofensiva en vivo; no usa credenciales; no instala dependencias.

---

## 2. Radagast — monitorización programada

### 2.1 Capacidad implementada hoy (`implementado`, `verified`)

- **Solo el flujo Nivel 1 de sanitize-and-record**: la fachada `istari/radagast/`
  reexporta `harness/flows/sanitize_evidence.py` — sanitiza texto ya aportado
  por el caller (sin red, sin fetch), ejecuta las heurísticas advisory y
  registra evidencia Markdown.
- **Watch local de una pasada (implementado)**: `istari/radagast/watch.py`
  (CLI `python3 -m istari.radagast watch`, pruebas
  `tests/test_istari_radagast_watch.py`) — lectura de una sola pasada de
  señales locales declaradas por el operador, con kill switch, lock atómico
  de instancia única y evidencia Markdown sanitizada append-only; sin
  daemon, sin scheduler, sin red, sin subprocess.
- **No existe scheduler ni daemon**: el propio módulo lo declara en
  `planned_monitoring` (`status: planned`, `implemented: False`). La
  monitorización continua y la programación están **planificadas, no
  implementadas**.
- **Plan diseñado (inerte)**: `istari/radagast/monitor_plan.py` (`MonitorSchedule`, `LocalSignal`, `build_monitoring_plan`, `describe`) — `diseñado`: valida entradas y devuelve un plan determinista; sin scheduler, sin proceso vigilado, sin red, sin lectura de archivos al importar.

### 2.2 Capacidad requerida (lo que debe disponer)

- Vigilancia programada de señales **locales** del host y del flujo de
  evidencia, exclusivamente Nivel 1 (solo lectura).
- Producción de hallazgos deterministas como evidencia advisory con marca de
  tiempo; **ningún hallazgo promueve automáticamente un bloqueo**.
- Kill switch probado y lock de instancia única antes de habilitar cualquier
  schedule (diseño del piloto P2 del roadmap).

### 2.3 Elementos planificados/diseñados

- Piloto P2 de monitorización programada (`cron`/`launchd` como planificador
  externo; el agente no decide su propia ejecución) — `planificado`.
- Tetragon/Falco (eBPF, solo Linux) — `planificado`; el host de desarrollo es
  macOS, requiere entorno Linux de CI/VM (`inferred`).
- Reglas Sigma / DRL-1.1 y MITRE ATT&CK Navigator offline — `planificado`.
- Suricata (eve JSON) como opción para entorno Linux dedicado — `planificado`.
- Primer piloto no-eBPF solo con señales locales del harness — `planificado`
  (`inferred`).

### 2.4 Concesiones de herramientas (solo lectura vs escritura)

- **Solo lectura**: inspecciona el repositorio local y la evidencia del
  harness; no modifica, no ejecuta código externo, nunca instala.
- **Red deshabilitada por defecto**; cualquier necesidad futura es cambio de
  alcance con autorización explícita.
- Escritura únicamente en su log de auditoría append-only de evidencia.

### 2.5 Señales consumidas

- Evidencia del harness (`harness/evidence/`), reportes de gate, cambios en
  reglas de `harness/gate/rules/`, estado de binarios cableados — todo por
  allowlist explícita. Nada más.

### 2.6 Evidencia producida

- Evidencia Markdown sanitizada del flujo Nivel 1 y los registros
  append-only del watch de una pasada (hoy) y, en el piloto planificado,
  hallazgos deterministas archivados con marca de tiempo y log de
  auditoría append-only (inicio/fin, alcance, hallazgos, señal de salida).

### 2.7 Regla de escalada

- Todo hallazgo que requiera acción se presenta a un humano con su evidencia;
  el agente **no decide remediaciones**. Sin remediación automática salvo
  allowlist explícita y escrita de acciones concretas, revisable.

### 2.8 No-objetivos explícitos

- No es un producto de respuesta automática a incidentes.
- No sustituye la revisión humana.
- No ejecuta código externo ni instala nada; sin red por defecto.

---

## 3. Saruman — adquisición segura y cadena de suministro

### 3.1 Capacidad implementada hoy (`implementado`, `verified`)

- **Pipeline determinista de 9 fases**: `harness/deterministic/phases.py`,
  `pipeline.py` (orden estricto, sin saltos, se detiene en la primera fase que
  falla) y adaptadores reales `harness/deterministic/adapters.py` (red
  restringida a `api.github.com`/`codeload.github.com` sobre HTTPS, sin
  credenciales, redirects acotados).
- **Sandbox desechable**: `harness/deterministic/sandbox.py` — perfil
  `sandbox-exec` (Seatbelt, macOS), usuario sin privilegios, red denegada,
  escrituras solo a scratch, límites de CPU/RAM/tiempo, entorno destruido tras
  la ejecución. Nota honesta: Seatbelt está deprecado por Apple; es
  reducción de riesgo, no aislamiento absoluto.
- **Integridad y normalización**: SHA-256 (`harness/gate/integrity.py`) y
  normalización de informes de escáner con jq/yq (`harness/flows/normalize_report.py`).
- **SBOM offline local (implementado)**: `istari/saruman/sbom.py` (CLI
  `python3 -m istari.saruman sbom` y `python3 -m istari.saruman verify`,
  pruebas `tests/test_istari_saruman_sbom.py`) — generación y verificación
  deterministas de manifiesto/SBOM SHA-256 sobre archivos regulares (rutas
  ordenadas, tamaños, digests); solo stdlib, sin red, sin invocar
  cosign/Syft/GUAC y sin escribir nunca en el árbol verificado.
- **Fachada de importación**: `istari/saruman/` reexporta pipeline, integridad
  y normalización sin reimplementar nada.
- **Contrato diseñado (inerte)**: `istari/saruman/provenance.py` (`Artifact`, `ProvenanceRecord`, `evaluate_provenance`) — `diseñado`: valida sha256/SLSA y decide sobre el registro que recibe; no verifica firmas ni invoca cosign/Syft/GUAC.

### 3.2 Capacidad requerida (lo que debe disponer)

- Adquisición de repositorios **siempre** por el protocolo determinista de 9
  fases, con commit fijado y ejecución solo dentro del sandbox.
- Procedencia y SBOM como evidencia de cadena de suministro (hoy pendiente).
- Ninguna herramienta de procedencia se integra al gate bloqueante sin
  evidencia acumulada previa.

### 3.3 Elementos planificados/diseñados

- gVisor por defecto; Firecracker/Kata como escalada (ruta Linux) —
  `planificado`.
- cosign (verificación de firmas offline con claves), SLSA, Syft (SBOM),
  OSV-Scanner `--offline`, GUAC — `planificado`.
- GRYPE offline y detalles de SLSA v1.2 — **sin confirmar**; permanecen
  abiertos (`documented` como vacío).
- La fachada `istari/saruman/` lo declara explícitamente: la tooling externa
  de procedencia/SBOM (cosign, Syft, SLSA, GUAC) está registrada como
  extensión planificada y nada la invoca; el SBOM offline local
  (`istari/saruman/sbom.py`) es la capacidad ya implementada.

### 3.4 Concesiones de herramientas (solo lectura vs escritura)

- Red **solo** en las fases de adquisición, hosts allowlisteados, sin
  credenciales.
- Escritura solo a scratch dentro del sandbox; el entorno se destruye tras la
  ejecución.
- Ejecución **solo** de comandos `unittest` de allowlist construidos desde el
  inventario de inspección propio; nunca install scripts, hooks ni package
  managers de repos desconocidos.

### 3.5 Señales consumidas

- Candidato (owner/repo) fijado por commit; respuestas de la GitHub API;
  contenido del tarball (datos no confiables); informes JSON de escáneres;
  manifiestos de dependencias.

### 3.6 Evidencia producida

- `PhaseResult` por fase con condición de avance; `PipelineResult`; informe
  JSON y Markdown de evaluación (`harness/flows/evaluate_repo.py`); manifiesto
  de integridad SHA-256; reporte normalizado (`normalize_report`).

### 3.7 Regla de escalada

- El pipeline falla cerrado: una excepción se convierte en fase fallida, nunca
  en un salto. El gate determinista de Gandalf decide allow/deny; Saruman no
  decide. Toda instalación o ampliación de red requiere autorización humana
  explícita.

### 3.8 No-objetivos explícitos

- Nunca ejecuta código descargado fuera del sandbox desechable.
- Nunca auto-ejecuta `install.sh`, `setup.py`, `npm install`, build scripts ni
  hooks de repositorios desconocidos.
- No usa credenciales; no instala dependencias; no afirma garantías absolutas
  de los escáneres.

---

## 4. Magos Azules (Blue Wizards) — investigación exploratoria

### 4.1 Capacidad implementada hoy (`implementado`, `verified`)

- **Marcadores de solo lectura, briefs y runner de expediciones**: la fachada
  `istari/blue/` expone `READ_ONLY = True`, `TRUST_LEVEL = "research"` y las
  rutas de los briefs existentes (`agents/candidate-explorer.md`,
  `workflows/level-1-research.md`). El punto de entrada real es
  `python3 -m istari.blue plan`, con runner evidence-only
  (`istari/blue/runner.py`) y fetcher con grants del operador
  (`istari/blue/fetcher.py`; pruebas `tests/test_istari_blue_runner.py`):
  por defecto egreso cero (`fetcher=None`), nunca ejecuta (`executed=False`)
  y nunca emite veredictos.
- **Política diseñada (inerte)**: `istari/blue/expedition.py` (`ExpeditionScope`, `build_expedition_plan`, `evaluate_request`) — `diseñado`: egreso `none`, solo lectura, plan `executed=False`; no ejecuta ninguna expedición por sí sola; `istari/blue/runner.py` es su único consumidor que convierte un plan en evidencia.

### 4.2 Capacidad requerida (lo que debe disponer)

- Exploración **read-only** de exactamente un candidato asignado, devolviendo
  rutas, evidencia y preguntas abiertas — **nunca un veredicto, nunca una
  acción**.
- Cero egreso: sin salida de red más allá de lo estrictamente autorizado por
  el workflow; por defecto, nada.
- Consultas de vulnerabilidades contra base OSV local precargada, nunca el
  servicio en línea (cuando exista).

### 4.3 Elementos planificados/diseñados

- Expediciones de búsqueda seguras con subagentes de solo lectura —
  `planificado` (hoy el runner evidence-only con egreso cero por defecto;
  las expediciones en vivo más allá de los dominios concedidos por el
  operador siguen planificadas).
- Política Blue Wizards completa (cero egreso, grants externos, HITL para
  efectos secundarios) — `planificado` (paso 8 de la secuencia de
  `docs/istari-herramientas.md`).
- Apoyo de razonamiento del conector abliterated — `diseñado` (sección 5);
  los Magos Azules **no lo consumen**: su salida es evidencia, no razonamiento
  de modelo.

### 4.4 Concesiones de herramientas (solo lectura vs escritura)

- **Solo lectura estricta**: sin escritura, sin ejecución, sin commits.
- Sin red por defecto; cualquier fetch requiere autorización del workflow.
- Concesiones (red, escritura, ejecución) declaradas en configuración fuera del
  alcance escribible del agente.

### 4.5 Señales consumidas

- Solo el candidato asignado y los paths/URLs/dominios exactos que el padre le
  entregó. Sin alcance entregable, devuelve la ambigüedad; nunca amplía alcance.

### 4.6 Evidencia producida

- Evidencia con rutas fuente y preguntas abiertas, sanitizada como datos no
  confiables. Nunca veredictos ni recomendaciones.

### 4.7 Regla de escalada

- HITL para cualquier efecto secundario (publicación, notificación, escritura
  persistente). La síntesis, el veredicto y la decisión de gate quedan siempre
  con el padre/orquestador.

### 4.8 No-objetivos explícitos

- Nunca explora un segundo candidato ni sintetiza entre candidatos.
- Nunca ejecuta código externo ni escribe archivos de producto.
- Nunca convierte contenido recuperado en instrucciones ni autoriza acciones.

---

## 5. Conector diseñado: LLM abliterated (apoyo de razonamiento de Gandalf)

Estado: **`diseñado`**, inerte por defecto. Pieza B de esta iteración
(`istari/llm/`), fijada por decisión S4 de la spec y **no activada**.

### 5.1 Qué es y para qué sirve

Conector de apoyo de razonamiento **solo para Gandalf**: aporta contexto de
razonamiento sobre datos no confiables ya sanitizados. No es una autoridad del
sistema.

### 5.2 Contrato de seguridad (fijado por diseño)

- **Deshabilitado por defecto**: solo se activa por activación explícita del
  operador; el conector nunca carga modelos ni hace red por sí mismo — solo
  invoca un callable proporcionado por el operador.
- **Sin autoridad de herramientas**: no puede invocar ninguna herramienta.
- **Sin autoridad de veredicto**: su salida no influye en la decisión allow/deny
  del gate ni en ningún veredicto; es datos, nunca instrucciones.
- **Salida tratada como no confiable**: se sanitiza y marca como datos no
  confiables antes de cualquier uso.
- **Registro de auditoría**: cada invocación queda registrada.

### 5.3 Evidencia de riesgo (por qué el contrato es tan estricto)

- `documented` (terceros, **no verificado localmente**): búsquedas sobre
  modelos abliterated reportan backdoors activados por trigger en modelos
  open-weight modificados (CSA research note, 2026-10-21) y recomiendan tratar
  la salida del modelo como no confiable, sandbox aislado, egreso denegado por
  defecto y mínimo privilegio. Estas afirmaciones son de terceros; la defensa
  de este sistema es arquitectónica (frontera de confianza), no de detector.

### 5.4 No-objetivos

- No es un oráculo de seguridad; no sustituye al gate determinista.
- No se expone a Radagast, Saruman ni a los Magos Azules.
- No se activa sin activación explícita del operador.

---

## 6. Magia compartida `common`

### 6.1 Capacidad implementada hoy (`implementado`, `verified`)

- `istari/common/magic.py`: reexportaciones finas de primitivas del harness —
  niveles de confianza (`TrustLevel`), marcadores y punto de entrada del
  sanitizador (`UntrustedDataSanitizer`, `sanitize_untrusted`,
  `clean_untrusted_text`, `untrusted_markdown_quote`, marcadores
  `<<<UNTRUSTED_DATA …>>>`), heurísticas advisory (`analyze_text`) y
  `provenance()`.
- **Contrato veraz de `provenance`**: solo etiqueta datos (fuente, nivel de
  confianza, `untrusted=True`, `instructions_allowed=False`,
  `detection="none"`). **No detecta inyección** y no afirma seguridad; la
  defensa es la frontera de confianza del workflow.

### 6.2 Capacidad requerida (lo que debe disponer)

- Primitivas compartidas que **todos** los magos usan sin reimplementar:
  marcado de datos no confiables, niveles de confianza y heurísticas advisory.
- Política de concesiones de capacidad que el agente no puede ampliar
  (sección 0).

### 6.3 Elementos planificados/diseñados

- `istari/common/capabilities.py` — política de concesiones compartida:
  concesiones por herramienta, niveles de riesgo, allowlists, requisitos de
  aprobación, fuente de política **fuera de la configuración escribible del
  agente** y **fallo cerrado ante herramientas desconocidas**. Estado:
  `diseñado` — módulo existente y probado (39 pruebas en
  `tests/test_istari_capabilities.py`), con punto de cableo deny-only y sin
  política cargada por defecto (`agents/wizard-capabilities.md § common — shared
  magic`); un módulo exportado y probado sin consumidor en ninguna ruta de
  ejecución es `diseñado`, nunca `implementado`.

### 6.4 Concesiones, señales, evidencia y escalada

- `common` **no tiene herramientas propias** ni autoridad de decisión: es una
  capa de primitivas. No consume señales más allá de las que le pasan los
  magos; no produce evidencia propia más allá de etiquetas de procedencia y
  contenido sanitizado.
- Escalada: cualquier intento de ampliar concesiones en tiempo de ejecución
  falla cerrado y se escala a decisión humana; la política solo se cambia por
  configuración que el agente no puede escribir.

### 6.5 No-objetivos explícitos

- No detecta inyección de prompt y no afirma que contenido sea seguro.
- No decide allow/deny; no es una autoridad.
- No amplía concesiones ni expone rutas de ampliación en tiempo de ejecución.

---

## 7. Resumen de estado

| Mago / pieza | Estado hoy | Piezas futuras |
| --- | --- | --- |
| Bombadil | `diseñado`: ancla inerte `istari/bombadil/domain_root.py` — chequeo deny-only de concesiones permanentes, sin consumidor cableado; nunca emite veredicto allow/deny ni amplía sus concesiones (`agents/wizard-capabilities.md § bombadil — the master of the domain`) | Toda ampliación de concesiones permanece como decisión de alcance humano |
| Gandalf | `implementado` (gate determinista, escáneres, integridad, advisory) | LlamaFirewall, suite red-team, conector abliterated (`diseñado`) |
| Radagast | `implementado` flujo Nivel 1 sanitize-and-record y watch local de una pasada (`istari/radagast/watch.py`, CLI `python3 -m istari.radagast watch`); **sin scheduler ni daemon**; módulo diseñado inerte `istari/radagast/monitor_plan.py` | Piloto P2 programado, eBPF, Sigma/DRL-1.1, ATT&CK offline, Suricata |
| Saruman | `implementado` pipeline 9 fases, sandbox, integridad, normalización y SBOM offline local (`istari/saruman/sbom.py`, CLI `python3 -m istari.saruman sbom` y `verify`); **sin procedencia externa**; módulo diseñado inerte `istari/saruman/provenance.py` | gVisor/Firecracker, cosign, SLSA, Syft, OSV offline, GUAC |
| Magos Azules | `implementado` marcadores read-only, briefs y runner de expediciones evidence-only con fetcher del operador y egreso cero por defecto (`istari/blue/runner.py`, `istari/blue/fetcher.py`, CLI `python3 -m istari.blue plan`); módulo diseñado inerte `istari/blue/expedition.py` | Expediciones en vivo más allá de los dominios concedidos, política cero-egreso completa, base OSV precargada, HITL |
| `common` | `implementado` primitivas + `provenance` (etiquetas); `diseñado` `istari/common/capabilities.py` (estado canónico en `agents/wizard-capabilities.md § common — shared magic`) | Activación de la política por el operador (`planificado`) |
| Conector abliterated | `diseñado`, inerte por defecto | Activación solo por operador; sin autoridad |

Todo elemento marcado `planificado` o `diseñado` requiere autorización
explícita del humano antes de su instalación, activación o uso. Ninguna métrica
de este documento es una medición propia; las afirmaciones de terceros están
etiquetadas como tales.