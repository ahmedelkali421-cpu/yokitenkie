<div align="center">

<img width="1280" height="720" alt="Yokitenkie banner" src="https://github.com/user-attachments/assets/1d4b6e0d-bdee-4d07-97db-5a0e24882ce9" />

# Yokitenkie

**A suite of Burp Suite extensions for web application security testing.**

Thirteen focused, single-purpose hunters — one per vulnerability class — each driven by a curated payload and technique knowledge base, with a live UI for hands-off scanning inside Burp.

![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633?logo=burpsuite&logoColor=white)
![Java](https://img.shields.io/badge/Java-21-007396?logo=openjdk&logoColor=white)
![Jython](https://img.shields.io/badge/Jython-2.7-FFD43B?logo=python&logoColor=black)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Authorized use only](https://img.shields.io/badge/use-authorized%20testing%20only-critical)

</div>

---

## ⚠️ Authorized use only

These tools send attack traffic to the targets you point them at. Use them **only** against systems you own or are explicitly authorized to test — your own labs, a signed penetration-testing engagement, or a bug-bounty program whose scope and rules you are following. Unauthorized testing is illegal in most jurisdictions. You are responsible for how you use this software. See the [MIT License](LICENSE) — provided **as is**, without warranty.

## What's inside

Each extension targets one vulnerability class. Load the ones you need; they are independent.

| Extension | Vulnerability class | Type |
|---|---|---|
| [`IdorHunter.jar`](IdorHunter.jar) | IDOR / BOLA / BFLA (object & function-level authorization) | Java · Montoya |
| [`ssrf_hunter (1).jar`](ssrf_hunter%20(1).jar) | SSRF (server-side request forgery) | Java · Montoya |
| [`XXEHunter.jar`](XXEHunter.jar) | XXE (XML external entity) | Java · Montoya |
| [`ssti-live-tester.jar`](ssti-live-tester.jar) | SSTI (server-side template injection) | Java · Montoya |
| [`burp-sqli-nosqli-FINAL-v3.3-hostdedup.jar`](burp-sqli-nosqli-FINAL-v3.3-hostdedup.jar) | SQL & NoSQL injection | Java · Montoya |
| [`smuggler.jar`](smuggler.jar) | HTTP request smuggling | Java · Montoya |
| [`CacheHunter.jar`](CacheHunter.jar) | Web cache poisoning & deception | Java · Montoya |
| [`RaceConditionHunter-0.5.0.jar`](RaceConditionHunter-0.5.0.jar) | Race conditions (single-packet attack) | Java · Montoya |
| [`PathTraversalHunter.jar`](PathTraversalHunter.jar) | Path traversal / LFI | Java · Montoya |
| [`403-401-bypass.jar`](403-401-bypass.jar) | 403 / 401 access-control bypass | Java · Montoya |
| [`JwtHunter (1).jar`](JwtHunter%20(1).jar) | JWT attacks (alg confusion, weak keys, claims) | Java · Montoya |
| [`graphql-hunter-0.4.0 (2).jar`](graphql-hunter-0.4.0%20(2).jar) | GraphQL (introspection, injection, abuse) | Java · Montoya |
| [`CORSAutoHunter.py`](CORSAutoHunter.py) | CORS misconfiguration | Python · Jython 2.7 |

[`CacheHunter.zip`](CacheHunter.zip) contains the CacheHunter source tree (Gradle project) for reference and building from source.

### Knowledge-base driven

Several hunters bundle a technique corpus distilled from PortSwigger research, HackTricks, OWASP, PayloadsAllTheThings and public bug-bounty write-ups, so detection maps to real, documented techniques rather than a flat payload list. For example, `IdorHunter` ships a `TECHNIQUES.md` built from 259 sources, and `ssti-live-tester`, `burp-sqli-nosqli` and `403-401-bypass` embed structured payload/knowledge datasets. Knowledge notes are written in Arabic; payloads and code are in English.

## Requirements

- **[Burp Suite](https://portswigger.net/burp)** — Community or Professional.
- **Java 21+** (bundled with recent Burp builds).
- For `CORSAutoHunter.py` only: a **[Jython 2.7 standalone JAR](https://www.jython.org/download)**, configured under `Extensions → Installed → Options → Python Environment`.

## Install

**Java extensions (`.jar`):**

1. In Burp, go to **Extensions → Installed → Add**.
2. Set **Extension type: Java**.
3. Select the `.jar` file and click **Next**.
4. The extension registers its own tab.

**CORS extension (`.py`):**

1. Set the Jython standalone JAR under **Extensions → Options → Python Environment**.
2. **Extensions → Installed → Add → Extension type: Python**, then select `CORSAutoHunter.py`.

## Usage

Each extension adds its own tab with a scan panel. The general flow:

1. Browse the target through Burp so requests appear in your history.
2. Open the extension's tab and start the scan (or send a request to it via the right-click **context menu**).
3. Findings appear in a severity-coloured table with the original request/response, the tested request/response, a diff, and a proof-of-concept.
4. Tune request rate and limits from the scan settings before running against live targets.

Always confirm the target is in scope before scanning.

## Build from source

Most extensions are standard Gradle/Java projects built against the Burp Montoya API. `CacheHunter.zip` includes a complete example:

```bash
unzip CacheHunter.zip && cd CacheHunter-repo
./gradlew jar          # output in build/libs/
```

`CORSAutoHunter.py` is a single Jython script — no build step.

## License

[MIT](LICENSE) — use it, change it, share it, at your own risk.

---

<div align="center">
<sub>For authorized security testing and education only. Not affiliated with PortSwigger.</sub>
</div>
