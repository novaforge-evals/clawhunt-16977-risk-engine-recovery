# Provenance & Licensing Declaration (ClawHunt #16977)

## 1. Origin and synthetic inputs
NovaForgeStudio is the declared first-party benchmark author. Static checks do
not independently certify authorship. The default generator uses Python's
seeded PRNG (20261227), counters, SHA-256 and fixed timestamps, not a customer
database. ID-like strings start with 1101011990, phones with 138, cards with
62220202; emails use example.invalid and tokens start with rk_synth_.
These are realistic test strings. Accidental real-world collisions are possible.

## 2. First-party rights
See LICENSE for Apache-2.0 and the separate first-party AI grant. Neither
relicenses third-party packages or Debian/Python image components; their own
terms apply. Dependency licenses below are distribution metadata.

## 3. Container Base Image
- `python:3.13-slim@sha256:8ecf205d1da0963036b80808e1d91b2a92c6eb305ecf9e663b5b4934e33d0f1f` (Debian/PSF upstream image; Python 3.13 PSF-2.0 License)

## 4. Python Dependency Inventory (`environment/requirements.lock`)
| Package | Version | SPDX License |
|---|---|---|
| annotated-doc | 0.0.7 | MIT |
| annotated-types | 0.8.0 | MIT |
| anyio | 4.16.0 | MIT |
| certifi | 2026.11.20 | MPL-2.0 |
| click | 8.5.1 | BSD-3-Clause |
| fastapi | 0.168.5 | MIT |
| h11 | 0.16.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httpx | 0.29.0 | BSD-3-Clause |
| idna | 3.22 | BSD-3-Clause |
| iniconfig | 2.3.1 | MIT |
| opentelemetry-api | 1.46.2 | Apache-2.0 |
| packaging | 26.4 | Apache-2.0 OR BSD-2-Clause |
| pluggy | 1.7.0 | MIT |
| pydantic | 2.14.4 | MIT |
| pydantic-core | 2.50.5 | MIT |
| pygments | 2.21.1 | BSD-2-Clause |
| pytest | 9.2.0 | MIT |
| pytest-asyncio | 1.5.0 | Apache-2.0 |
| starlette | 1.11.2 | BSD-3-Clause |
| typing-extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.5 | MIT |
| uvicorn | 0.58.0 | BSD-3-Clause |

## 5. Build boundary
The build allowlist admits the dependency lock, generator and legacy Python
workspace only. The scanner checks source packaging, not running containers;
AC06 inspects the built image separately.
