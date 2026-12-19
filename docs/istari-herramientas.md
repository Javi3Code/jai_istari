---
title: "Plan de herramientas y extensiones del sistema Istari"
type: planning
status: plan
language: es
scope: "jai_gandalf_agent → jai_istari"
date: 2026-12-17
---

# Plan de herramientas y extensiones — Istari

> **Este documento es un plan de solo lectura, no una implementación.** Nada de
> lo descrito está instalado, activo ni verificado en este repositorio: toda
> herramienta externa se marca `planificado`. No hay comandos de instalación en
> este documento ni afirmación de que algo esté instalado. Cada instalación
> requerirá autorización explícita y respetará las invariantes de seguridad de
> `AGENTS.md`: ningún contenido de internet se convierte en instrucciones
> ejecutables, nunca se auto-ejecutan instaladores ni hooks de repositorios
> desconocidos, y no hay acción ofensiva en vivo ni uso de credenciales.

## 1. Convención de evidencia y fecha de acceso

- Fecha de acceso de la investigación: **2026-12-17** (investigación reportada
  por el padre a través de tres exploradores; ver `odd/tasks/istari-rename-modules.md`,
  entrada L2). En esa investigación **no se realizó ninguna instalación**.
- Etiquetas de evidencia:
  - `documented` — el proyecto/vendor lo declara así (licencia, alcance,
    modo offline declarado por el proyecto fuente).
  - `verified` — comprobado en este repositorio (anclas de código del harness
    existente).
  - `inferred` — razonamiento propio de este plan (orden de adopción,
    viabilidad práctica en este host).
- Todo elemento externo es `planificado` hasta que exista una instalación
  autorizada con evidencia propia.

## 2. Línea base verificada (lo que Istari ya tiene)

Anclas verificadas en el código de este repositorio (`verified`):

- **Puerta determinista**: `harness/gate/security_gate.py`
  (`DeterministicSecurityGate`), escáneres en `harness/gate/scanners.py`,
  reglas locales auditadas en `harness/gate/rules/` (`semgrep-local.yaml`,
  `gitleaks.toml`).
- **Sandbox**: `harness/deterministic/sandbox.py` — perfil `sandbox-exec`,
  usuario sin privilegios, red denegada, escrituras solo a scratch, límites de
  CPU/RAM/tiempo, entorno desechable.
- **Sanitizador de datos no confiables**: `harness/probabilistic/sanitizer.py`
  (`UntrustedDataSanitizer`) — separación entre instrucciones confiables y
  datos no confiables.
- **Protocolo de 9 fases**: `harness/deterministic/phases.py` y
  `harness/deterministic/pipeline.py`.
- **Fachadas de mago**: `istari/` (`bombadil/`, `gandalf/`, `radagast/`,
  `saruman/`, `blue/`, `common/`) — reexportaciones finas del harness
  (`verified`); capacidades locales ya implementadas (`verified`):
  `istari/radagast/watch.py` (watch local de una pasada, CLI
  `python3 -m istari.radagast watch`), `istari/saruman/sbom.py` (SBOM
  offline local, CLI `python3 -m istari.saruman sbom` y `verify`) y
  `istari/blue/runner.py` + `istari/blue/fetcher.py` (runner evidence-only
  con fetcher del operador, CLI `python3 -m istari.blue plan`); módulos
  diseñados
  inertes (`diseñado`, sin consumidor cableado): `istari/radagast/monitor_plan.py`,
  `istari/saruman/provenance.py`, `istari/blue/expedition.py`,
  `istari/common/capabilities.py`, `istari/llm/abliterated.py` y
  `istari/bombadil/domain_root.py` — la raíz soberana del canon: chequeo
  deny-only y fail-closed de concesiones permanentes, sin veredicto
  allow/deny y sin ampliación de concesiones
  (`agents/wizard-capabilities.md § bombadil — the master of the domain`;
  sin scheduler ni daemon, sin tooling de procedencia externa, sin política
  cableada, conector sin activación).

El plan de esta sección extiende esa línea base; no la sustituye.

## 3. Gandalf — puerta de seguridad del agente

Objetivo: reforzar la puerta determinista con defensas probabilísticas y con
una suite local de regresión/red-team. Todo `planificado`.

### 3.1 LlamaFirewall (`planificado`, `documented`)

- Licencia **MIT**; funciona **localmente**; su núcleo es un **trío de
  escáneres** (prompt injection, tool misuse / goal hijack y aligned alignment
  checks según el proyecto fuente).
- Encaja como capa adicional sobre `harness/gate/`: el gate determinista sigue
  siendo la autoridad; LlamaFirewall aportaría escrutinio probabilístico de
  contenido no confiable.
- **No confirmado**: la disponibilidad de los modelos de LlamaFirewall **sin
  conexión** (offline). Antes de cualquier instalación debe verificarse si los
  modelos requeridos pueden ejecutarse localmente o si exigen red; si exigen
  red, se evalúa si eso es aceptable bajo la política de cero egreso de los
  Blue Wizards (sección 7).

### 3.2 CaMeL (`planificado`, `documented`)

- Propuesta de investigación que separa **control y datos**: un flujo de
  control confiable decide las acciones y los datos no confiables nunca
  reciben capacidad de decisión.
- Es un **artefacto de investigación**, no una herramienta de producción: se
  usa como referencia de diseño para endurecer
  `harness/probabilistic/sanitizer.py`, no como dependencia instalada.

### 3.3 Suite local de regresión y red-team (`planificado`, `documented`)

Cuatro herramientas para medir la puerta de forma reproducible y local:

- **AgentDojo** — banco de pruebas de inyección de prompts en agentes.
- **Garak** — escáner de vulnerabilidades de LLMs.
- **promptfoo** — Evaluación y red-team de prompts en formato de suite.
- **PyRIT** — framework de automatización de red-team de Microsoft.

Uso previsto: suite de regresión local que corre contra la puerta y el
sanitizador sin salir del host; los resultados alimentan reglas del gate.
`inferred`: ninguna de las cuatro se ejecuta contra sistemas de terceros ni en
entornos con datos reales; su entrada son casos sintéticos del propio banco.

## 4. Radagast — monitorización y detección

Objetivo: señales de detección sobre el host y el flujo de evidencia. Todo
`planificado`.

### 4.1 Tetragon / Falco (`planificado`, `documented`)

- Licencia **Apache-2.0**; basadas en **eBPF**; **solo Linux**.
- Consecuencia para este host (`verified` por restricción de plataforma,
  `inferred` en la solución): el host de desarrollo es macOS, por lo que la
  telemetría eBPF requiere un **entorno Linux de CI o una VM dedicada**.
- **Primer piloto (`inferred`)**: usa **solo señales locales no-eBPF**
  (registros del propio harness, eventos de sandbox, artefactos de las fases
  deterministas). eBPF queda para la fase Linux posterior.

### 4.2 Sigma / DRL-1.1 (`planificado`, `documented`)

- Reglas **Sigma** como formato de detección portable; **DRL-1.1** como base
  de reglas de detección de referencia.
- Encaja con el piloto no-eBPF: las reglas se escriben y prueban contra las
  señales locales del harness antes de necesitar telemetría del kernel.

### 4.3 MITRE ATT&CK Navigator (`planificado`, `documented`)

- Navegación de técnicas ATT&CK **offline** a partir de datos **STIX**:
  permite mapear las detecciones del piloto a técnicas sin consultar servicio
  alguno.

### 4.4 Suricata (`planificado`, `documented`)

- IDS con salida **eve JSON**: formato estructurado que el harness puede
  normalizar como evidencia.
- `inferred`: su despliegue real (interfaz, reglas, tráfico) queda fuera del
  piloto local; se registra como opción para un entorno Linux dedicado.

## 5. Saruman — adquisición segura de repositorios y cadena de suministro

Objetivo: reforzar las fases 4–9 del protocolo determinista. Todo
`planificado`.

### 5.1 Aislamiento (`planificado`, `documented`)

- **gVisor** como sandbox **por defecto** para la fase de ejecución.
- **Firecracker** / **Kata Containers** como **escalada** cuando el aislamiento
  de usuario no baste (microVMs).
- Hoy el sandbox es `sandbox-exec` en macOS (`verified`); gVisor/Firecracker
  son la ruta Linux (`inferred`).

### 5.2 Integridad y procedencia (`planificado`, `documented`)

- **cosign**: verificación de firmas **offline con claves** (sin necesidad de
  servicio de transparencia en línea para el caso de uso local).
- **SLSA**: procedencia de build como evidencia de la fase de adquisición.
- **Syft**: generación de **SBOM** del repositorio adquirido.
- **OSV-Scanner** con `--offline`: escaneo de vulnerabilidades contra una base
  de datos precargada, sin consultar el servicio en línea.
- **GUAC**: grafo de evidencia de cadena de suministro que une SBOM,
  procedencia y vulnerabilidades como artefacto consultable.
- **Contrato diseñado inerte**: `istari/saruman/provenance.py` fija la forma del registro y la decisión determinista; ninguna herramienta de §5.2 está instalada ni cableada (`verified`).
- **Capacidad local implementada (`verified`)**: `istari/saruman/sbom.py`
  genera y verifica SBOM/manifiestos SHA-256 offline sobre archivos
  regulares (CLI `python3 -m istari.saruman sbom` y `verify`); ninguna
  herramienta externa de esta sección está instalada ni invocada.

### 5.3 No confirmado (`documented` como vacío)

- **GRYPE**: su modo **offline** no está confirmado; no se planifica su uso
  offline hasta verificarlo.
- **SLSA v1.2**: los detalles de la versión no están confirmados; el plan usa
  SLSA como concepto de procedencia sin fijar todavía el nivel de build.

## 6. Blue Wizards — agentes de búsqueda seguros

Objetivo: los subagentes de búsqueda (nivel Research) operan con el mínimo
privilegio posible. Todo `planificado` / `inferred` (diseño de política):

- **Cero egreso**: los subagentes de búsqueda no tienen salida de red más allá
  de lo estrictamente autorizado por el workflow; por defecto, nada.
- **Base de datos OSV precargada**: las consultas de vulnerabilidades se
  resuelven contra una copia local precargada, nunca contra el servicio en
  línea.
- **Subagentes de solo lectura**: inspección sin escritura ni ejecución.
- **Concesiones de capacidad fuera del alcance escribible del agente**: los
  grants (red, escritura, ejecución) se declaran en configuración que el
  propio agente no puede modificar.
- **HITL para efectos secundarios**: cualquier efecto observable fuera del
  sandbox (publicación, notificación, escritura persistente) requiere
  aprobación humana explícita.
- **Política diseñada inerte**: `istari/blue/expedition.py` fija alcance relativo, egreso `none` y HITL por defecto; no ejecuta expediciones por sí sola (`verified`). El runner evidence-only `istari/blue/runner.py` es su único consumidor: convierte un plan en evidencia con fetcher inyectado por el operador y egreso cero por defecto (`verified`).

## 7. No hacer (excluyentes)

Queda **excluido** de este plan, sin excepción:

- Dependencias de runtime alojadas (**Lakera**, **Azure**) como requisito de
  funcionamiento: el sistema debe poder operar localmente.
- **LLM Guard**: proyecto **archivado**; no se adopta.
- **Acción ofensiva en vivo sin autorización escrita**: todo red-team es local,
  sintético y sobre sistemas propios.
- **Instaladores sin fijar versión** (sin pin de commit/versión): nada se
  instala desde `main` ni desde instaladores de última hora.
- **Hooks de repositorios desconocidos**: nunca se auto-ejecutan `install.sh`,
  `setup.py`, `npm install`, scripts de build ni hooks Git de repos ajenos
  (invariante de `AGENTS.md`).
- **Credenciales**: ningún componente del plan usa credenciales.

## 8. Secuencia de adopción ordenada

Cada paso declara su prerequisito y **una** comprobación de aceptación. Ningún
paso incluye comandos de instalación; la instalación en sí es un acto separado
que requerirá autorización explícita. Orden `inferred` por dependencias y por
riesgo creciente.

1. **Suite de regresión local (AgentDojo/Garak/promptfoo/PyRIT)** —
   Prerequisito: línea base del gate verificada (sección 2).
   Aceptación: la suite corre completa en local y produce un informe de
   regresión reproducible contra la puerta actual.
2. **LlamaFirewall como capa probabilística** — Prerequisito: paso 1 y
   verificación de la disponibilidad offline de sus modelos (punto 3.1).
   Aceptación: los tres escáneres procesan contenido de prueba local sin
   egreso de red no autorizado.
3. **SBOM + OSV-Scanner offline + cosign offline** — Prerequisito: paso 1 y
   base OSV precargada local.
   Aceptación: sobre un repositorio de prueba fijado por commit, se generan
   SBOM, se escanean con `--offline` y se verifica una firma cosign con clave
   local.
4. **SLSA + Syft + GUAC como evidencia de cadena de suministro** —
   Prerequisito: paso 3.
   Aceptación: el grafo GUAC une SBOM, procedencia y vulnerabilidades del
   repositorio de prueba en un artefacto consultable.
5. **Piloto Radagast no-eBPF con Sigma/DRL-1.1 y ATT&CK Navigator offline** —
   Prerequisito: pasos 1–2 y señales locales del harness disponibles.
   Aceptación: al menos una regla Sigma/DRL detecta un evento sintético de las
   señales locales y se mapea a ATT&CK offline.
6. **eBPF (Tetragon/Falco) en entorno Linux de CI/VM** — Prerequisito: paso 5
   y entorno Linux dedicado disponible.
   Aceptación: la telemetría eBPF captura un evento sintético en el entorno
   Linux y se correlaciona con las reglas del piloto.
7. **gVisor por defecto; Firecracker/Kata como escalada** — Prerequisito:
   paso 6 (entorno Linux) y evaluación del sandbox actual en macOS.
   Aceptación: la fase de ejecución corre bajo gVisor por defecto y la escalada
   a microVM se demuestra con un caso de prueba sin privilegios.
8. **Política Blue Wizards (cero egreso, grants externos, HITL)** —
   Prerequisito: pasos 1–5 estables.
   Aceptación: un subagente de búsqueda intenta una acción fuera de sus grants
   y la política la bloquea y la escala a HITL, con evidencia registrada.

## 9. Elementos no confirmados (preservados como abiertos)

- LlamaFirewall: disponibilidad de modelos **offline** — sin confirmar.
- GRYPE: modo **offline** — sin confirmar.
- SLSA **v1.2**: detalles de la versión — sin confirmar.
- eBPF en el host macOS: no aplicable; requiere Linux (CI/VM) — confirmado por
  restricción de plataforma.

Estos puntos se resuelven con verificación propia antes de cualquier
instalación; hasta entonces permanecen abiertos y no bloquean el diseño.

## 10. Guía de fuentes primarias para la seguridad de herramientas (2026-12-17)

Registro de la orientación de fuentes primarias consultada el **2026-12-17**.
Esta sección documenta guía de diseño: **no introduce ninguna instalación ni
herramienta nueva**; todo lo aquí descrito queda `planificado` y las
invariantes de `AGENTS.md` se mantienen (ningún contenido de internet se
convierte en instrucciones ejecutables, sin instaladores de repositorios
desconocidos, sin acción ofensiva en vivo ni uso de credenciales).

### 10.1 OWASP AI Agent Security Cheat Sheet (`documented`)

Fuente: <https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html>

- **Herramientas mínimas**: el agente solo recibe las herramientas
  estrictamente necesarias para su tarea.
- **Acotación por herramienta**: cada herramienta se define con su propio
  alcance (recursos y acciones), no con un permiso global.
- **Conjuntos de herramientas separados por nivel de confianza**: los niveles
  Research y Execution reciben conjuntos de herramientas distintos.
- **Autorización explícita para operaciones sensibles**: toda operación
  sensible requiere aprobación humana explícita.
- **Configuración que el agente no puede escribir**: los grants y la
  configuración de herramientas viven fuera del alcance escribible del agente.
- **La configuración del proyecto solo puede acotar, no ampliar**: un
  `project config` puede restringir los permisos, nunca conceder más.
- **Aprobación ligada a la acción exacta y consumida atómicamente**: el token
  de aprobación se liga a la acción concreta y se consume en un solo uso.
- **Fallar cerrado (`fail closed`)**: ante duda o error, la operación se
  deniega.
- **Registros fuera del área escribible del agente**: los logs se escriben en
  una zona que el agente no puede modificar.

### 10.2 Especificación MCP — Tools, versión 2026-07-28 (`documented`)

Fuente: <https://modelcontextprotocol.io/specification/2026-07-28/server/tools>

- Las **tools son controladas por el modelo**: el servidor las expone, pero la
  decisión de invocarlas recae en el modelo.
- **Humano en el circuito con capacidad de denegar**: el ser humano puede
  rechazar cualquier invocación.
- **Las anotaciones no son confiables** salvo que provengan de servidores
  confiables.
- **Validar entradas y sanear salidas** antes de ejecutar y tras obtener los
  resultados.
- **Confirmar operaciones sensibles** antes de ejecutarlas.
- **Mostrar las entradas** de la herramienta al humano antes de la ejecución.
- **Timeouts** en toda invocación.
- **Auditoría**: cada invocación queda registrada.

### 10.3 Modelos abliterated (`diseñado`, no instalado)

- Nota de **CSA (2026-10-21)** sobre backdoors disparados por trigger en
  modelos abliterated: **afirmación de terceros, no verificada localmente**
  (`documented` únicamente como afirmación externa).
- Consecuencia de diseño: la salida de estos modelos se trata como
  **no confiable**; se ejecutan en **sandbox**, con **egreso denegado por
  defecto**, **mínimo privilegio** y **aprobación humana** para cualquier
  efecto sensible.
- Estado en este repositorio: **ningún modelo está instalado**. El conector
  `istari/llm/abliterated.py` está `diseñado`, **deshabilitado por defecto** y
  **sin autoridad sobre herramientas ni sobre el veredicto** del gate.