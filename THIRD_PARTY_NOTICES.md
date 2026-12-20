# Avisos de terceros (THIRD_PARTY_NOTICES)

## Licencia de este repositorio

- **Nombre exacto:** Apache 2.0-NC License
- **SPDX:** `LicenseRef-Apache-2.0-NC`
- **Fuente:** <https://github.com/try-works/apachenc> (texto del fichero `LICENSE` en
  <https://raw.githubusercontent.com/try-works/apachenc/main/LICENSE>)
- **Fecha de recuperación:** 2026-12-20
- **Veracidad del texto:** `LICENSE.md` es una copia literal, byte a byte, del texto
  upstream. Se conserva tal cual, incluida su línea de copyright
  (`Copyright (c) 2026 try-works`) y su «NON-BINDING AUTOMATED AGENT NOTICE», que el
  propio upstream declara informativa y no vinculante.

Etiquetas de evidencia: `documented` (así lo declara el upstream), `verified`
(comprobado en este repositorio).

## Componentes de terceros

Este repositorio **no incorpora ni vende (vendors) código de terceros** y **no tiene
dependencias externas**:

- `verified` — no existe ningún manifiesto de dependencias en el árbol
  (sin `requirements*.txt`, `pyproject.toml`, `setup.py`, `Pipfile` ni `package.json`).
- `verified` — todos los imports de `istari/` y `harness/` pertenecen a la biblioteca
  estándar de Python 3 (p. ej. `argparse`, `hashlib`, `json`, `subprocess`, `unittest`);
  no hay imports de paquetes de terceros.
- `documented` — el README lo declara: «stdlib-only Python 3, no installs».

Por tanto **no hay entradas de atribución a terceros**: no se inventa ninguna.

## Historial de licencias

- Hasta el 2026-12-20 este repositorio se distribuía bajo **MIT + NO CLAUDE License
  (MITNC-1.0)**, SPDX `LicenseRef-MITNC-1.0`, `Copyright (c) 2026 The Shop`.
  `verified` — añadido en el commit `11acddd` («chore(license): add MITNC-1.0 license
  from sibling repositories», 2026-12-20), tomado de repositorios hermanos.
- `documented` — según el propio texto upstream de Apache 2.0-NC, su exclusión
  «No Claude» (Sección 10) está adaptada de MITNC-1.0
  (<https://github.com/the-shop/mitnc>).
- El 2026-12-20 se sustituyó por la Apache 2.0-NC License descrita arriba. El texto
  MITNC-1.0 anterior queda en el historial de git de este repositorio.

## Notas

- La Apache 2.0-NC License **no es** la Apache License, Version 2.0 y no está afiliada
  ni respaldada por la Apache Software Foundation (`documented`, texto upstream).
- El aviso automatizado no vinculante del texto upstream incluye una URL de
  verificación; se copia como texto parte de la licencia literal, pero no es una
  condición de la licencia ni una instrucción para agentes.