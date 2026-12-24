# Plan de migración a Rust

Migración del extractor forense de anomalías SMS/GSM a Rust manteniendo el
script Python en paralelo como referencia y oráculo de verificación.

## Decisiones confirmadas

- **Único subcomando**: `extraer`. No se portan `detectar`, `validar` ni
  `autotest`; en Python ya fueron eliminados junto con el parser del DOCX.
  `SMSAnomalyDetector` se conserva en Python como clase interna usada por
  `extraer`.
- **Salida siempre JSON guardado en archivo**: no se imprimen resultados por
  consola y no existe menú interactivo ni flags de formato.
- **Consola discreta**: solo diagnósticos, errores y progreso por `stderr`;
  `stdout` queda vacío.
- **Entrada**: carpeta `--dir` / `--carpeta` (por defecto `capturas/` del
  repositorio), archivo individual `--file` (alias obsoleto), PDU individual
  `--pdu` y modo SMSC `--smsc auto|yes|no`. En `--pdu` el ítem usa
  `frame_number: null`, `protocol: "PDU"`, `transport: "CLI"`.
- **Reglas activas**: V1, V4/iMelody, A1, A2, A3, A7, A8, C2 y C4. No se
  portan V2, V3, V5, V6, A4–A6, A9–A10, B1–B6, C1 ni C3.
- **Sin etiquetas de riesgo**: todas las anomalías se tratan igual.
- **C2 sin filtro de remitentes de servicio**.
- **V4/iMelody**: el texto visible (`analysis.decoded_text`) se corta en
  `END:IMELODY`; los bytes ocultos van a `covert_payload_hex` y
  `covert_payload_ascii`.
- **`analysis.location`**: A1, A2, A3, A7 y A8 usan siempre
  `TP-PID (cabecera TPDU)`. V1 usa `UDH Reference Number`; V4 usa
  `IEI 0x0C (UDH)` o `Carga útil post-UDH`; C2/C4 usan
  `Bytes sobrantes tras TP-UD`, `Bytes sobrantes tras STATUS-REPORT` o
  `Campos obligatorios STATUS-REPORT`.
- **`--only`**: filtra `items` y `correlation` por prefijo de vector
  conservando los totales analizados; `filter` solo existe en la raíz del
  JSON, nunca en `metadata`.
- **`--jobs auto`**: `max(1, min(CPUs lógicas, nº de archivos, 8))`.
- **Guardado automático**: `results/sms_extraer_YYYYMMDD_HHMMSS.json`, con
  sufijo `_2`, `_3`… si hay colisión; `--output RUTA` o `--output CARPETA`
  cambia el destino. El aviso de guardado solo se escribe en `stderr` si es
  TTY.
- **Carpeta inexistente/vacía/sin `.pcap`/`.pcapng`**: error por `stderr`,
  sin JSON y código `1`. Archivo inválido dentro de carpeta válida: error en
  `errors` (raíz) y código `1`. PDU inválida con `--pdu`: JSON guardado con
  `errors` y código `1`.
- **Códigos de salida de `extraer`**: `0` proceso correcto (con o sin
  hallazgos) y `1` error.

## Estado actual del proyecto Python (oráculo)

- `scripts/sms_anomaly_detector.py`: único subcomando `extraer` con reglas
  V1, V4/iMelody, A1, A2, A3, A7, A8, C2 y C4; solo biblioteca estándar.
- `scripts/sms_cli_common.py`: utilidades de consola/JSON, escaneo de
  carpetas y validación de cabecera PCAP; `determine_output_mode()` devuelve
  siempre JSON.
- `tests/test_anomaly_detector.py`: 70 tests sintéticos en verde, sin
  fixtures externos.
- `docs/ANOMALIAS_SMS.md`: documentación técnica de las 9 reglas activas.
- Toolchain Rust: `rustc 1.100.1` y `cargo 1.100.1` disponibles;
  `rustup` no está en `PATH`. Falta verificar el linker MSVC con una
  compilación mínima.

## Prerrequisitos

1. Verificar la toolchain estable (`rustc`, `cargo`, target
   `x86_64-pc-windows-msvc`).
2. Verificar o instalar **Visual Studio Build Tools** con "Desktop
   development with C++" para disponer del linker MSVC.
3. Compilar un proyecto mínimo de prueba.

## Estructura del proyecto Rust

Crate único en la raíz del repositorio, con librería compartida y un binario:

```text
Cargo.toml
src/
  lib.rs
  pcap.rs          # PCAP clásico, PCAPNG, enlaces, GSMTAP, SMPP, SCTP/M3UA/SCCP/TCAP/MAP y SGsAP/DTAP/RP
  gsm.rs           # DCS, GSM-7, UCS-2, BCD, UDH, SCTS
  sms.rs           # Parseo común de TPDU, RP-DATA, fuentes de parseo y modelos de datos
  detector.rs      # V1, V4, A1, A2, A3, A7, A8, C2, C4 y extracción de payloads
  json.rs          # Esquema JSON v2, metadatos y guardado automático con timestamp
  cli.rs           # Escaneo de carpeta, --only, --jobs, progreso por stderr y códigos de salida
  bin/
    sms_anomaly_detector.rs
tests/
  rust_*.rs        # Tests Rust; conviven con los tests Python .py existentes
PORTING.md
```

### Dependencias previstas

- `clap` para la CLI.
- `serde` y `serde_json` para JSON (con orden de campos estable donde aplique).
- `thiserror` para errores de librería y `anyhow` en el binario.
- `owo-colors` (opcional) para diagnósticos en `stderr`; sin menús
  interactivos, tablas ni spinners.
- Parsers de PCAP/PCAPNG/GSMTAP/SMPP propios con slices, sin `unsafe`,
  reutilizando la lógica ya probada.
- No se usan `cliclack`, `comfy-table` ni `indicatif`.
- No se necesita `zip` ni parser XML: `validar` y el DOCX no forman parte del
  alcance.

## Interfaz CLI

```text
sms_anomaly_detector extraer [--dir CARPETA | --file ARCHIVO] [--pdu HEX]
                            [--smsc auto|yes|no] [--jobs N|auto]
                            [--only IDS] [--output RUTA] [--progress | --no-progress]
```

- `--dir` / `-d` / `--carpeta`: carpeta con `.pcap`/`.pcapng`. Valor por
  defecto: `capturas/` del repositorio (en Python se resuelve como
  `ROOT/capturas` independientemente del cwd). En Rust documentar cómo se
  localiza la raíz y permitir siempre `--dir` explícito.
- `--file` / `-f`: alias obsoleto para un único archivo (también admite
  volcados hexadecimales en Python).
- `--pdu` / `-p`: PDU hexadecimal individual.
- `--smsc auto|yes|no`: modo de prefijo SMSC (por defecto `auto`).
- Leer todos los archivos `.pcap` y `.pcapng` de la carpeta, ordenados por
  nombre; ignorar el resto. Procesar cada archivo por separado.
- Lectura incremental de PCAP/PCAPNG (sin cargar el archivo completo en
  memoria) y filtrado para analizar solo GSMTAP (UDP/4729) y SMPP
  (TCP/2775/3550).
- Paralelismo por archivos con `--jobs auto|N`:
  - `auto` (por defecto): `max(1, min(CPUs lógicas, nº de archivos, 8))`.
  - `--jobs N`: usar N; `--jobs 1` fuerza el modo secuencial.
  - Mantener el orden determinista de resultados.
- Progreso discreto en `stderr` (porcentaje/archivo) solo en terminal
  interactiva; `--progress` lo fuerza y `--no-progress` lo oculta. Nunca se
  escribe en `stdout`; en TTY se reescribe una sola línea y se limpia al
  terminar.
- `--only A1,C2,V4`: prefijos/IDs separados por comas; filtra `items` y
  `correlation` conservando los totales analizados. En el JSON, `filter` va
  solo en la raíz.
- `--output RUTA` / `-o`: ruta o carpeta del JSON guardado. Si no se indica,
  `results/sms_extraer_YYYYMMDD_HHMMSS.json` relativo al cwd.
- Carpeta inexistente, vacía o sin capturas: error por `stderr`, sin JSON y
  código `1`. Archivo inválido dentro de carpeta válida: error en `errors` y
  código `1`.
- Códigos de salida: `0` proceso correcto (con o sin hallazgos), `1` error.
- Sin flags de formato, sin menú interactivo y sin subcomandos
  `detectar`, `validar` ni `autotest`.

## Esquema JSON v2 depurado

- Raíz en carpeta/archivo: `tool`, `schema_version` (`"2.0"`), `directory`
  (y `file` si aplica), `files`, `summary`,
  `metadata`, `errors` y `filter` solo cuando se usa `--only`.
- Raíz en `--pdu`: `tool`, `schema_version`, `pdu`, `items`,
  `correlation`, `summary`, `metadata`, `errors` y `filter` si aplica.
- `metadata` contiene solo `smsc_mode`.
- `summary` en carpeta/archivo: `files`, `files_with_findings`,
  `pdus_analyzed`, `items`, `correlated_anomalies`, `packets_read` y
  `sms_candidates`.
- `errors` raíz: errores de ejecución/carga (carpeta inexistente, archivo con
  formato inválido). En `--pdu` inválida es una lista de mensajes.
- `errors` por archivo: errores de parseo por paquete con
  `{"frame_number": N, "error": "..."}` (sin campo `packet`).
- Cada ítem de `items`:
  - `frame_number`: entero 1-based del frame/registro PCAP; `null` en
    `--pdu`.
  - `protocol` y `transport`: cadenas separadas (p. ej. `GSMTAP` /
    `UDP/4729`, `MAP/mt-forwardSM` / `SCTP/2957->2945`, `SMPP` / `TCP/2775`,
    `PDU` / `CLI`). No existe el campo `packet`.
  - `tpdu`: `message_type`, `tp_pid`, `tp_dcs`, `tp_udl`, `tp_udl_unit`,
    `tp_udhi`, `tp_mr`, `tp_sri`, `tp_srr`, `tp_mms`, `tp_oa`, `tp_da`,
    `tp_ra`, `sca` (omitiendo o vaciando los no aplicables).
  - `parse_validation`: **solo** `exact_length`, `expected_bytes` y
    `actual_bytes`. No incluir `confidence`, `length_ok`, `parse_path`,
    `source`, `smsc_mode` ni `transport`.
  - `analysis`: `primary_vector`, `location`, `mechanism`,
    `covert_payload_hex`, `covert_payload_ascii` y `decoded_text`.
  - `anomalies`: lista de `{"vector": "...", "details": "..."}`. Los
    `details` pueden citar `Paquete #N` sin corchetes.
- Solo aparecen archivos/ítems con hallazgos o errores de parseo; los totales
  analizados se conservan.
- Prioridad de vector principal:
  `V4 > V1 > A1/A2/A3/A7/A8 > C2/C4 > otras`.
- Documentación de etiquetas exactas: `docs/ANOMALIAS_SMS.md`.

## Parsing y reglas a portar

### Capa de parsing

- PCAP clásico microsegundos/nanosegundos LE/BE, PCAPNG (IDB/EPB/SPB),
  enlaces Ethernet/VLAN, Linux SLL/SLL2 y raw IP.
- GSMTAP solo en UDP/4729; SMPP `submit_sm`/`deliver_sm` (`short_message` y
  `message_payload`) en TCP/2775/3550.
- SS7/SIGTRAN: SCTP con reensamblado de fragmentos DATA, M3UA estricto y
  múltiples parámetros `0x0210`, SCCP XUDT/LUDT con fallback, TCAP/MAP,
  RP-DATA con MTI `& 0x07`, regex CP-DATA y TPDU directo en `sm-RP-UI` MAP.
- SGsAP según TS 29.118 (TLV y layout legado) sobre SCTP (por defecto puerto
  29118; otros puertos requieren Decode As en Wireshark).
- Autodetección de prefijo SMSC y parseo de TP-PID, DCS, UDH/UDHL/IEDL, CSMS
  y UDL.
- Volcados hexadecimales de PDUs por línea (texto) y PDU individual.
- `StatefulSMSAnalyzer` es un stub en Python: `evaluate_correlations()`
  devuelve `[]`; portar el mismo comportamiento (correlación vacía) salvo
  decisión posterior.
- Extracción de metadata del paquete: `frame_number`, `protocol` y
  `transport` separados; los mensajes de `details` usan `Paquete #N`.

### Reglas activas (condiciones exactas en `docs/ANOMALIAS_SMS.md`)

- V1 Single Text SMS: UDH CSMS válido con `total=1` y `seq=1`.
- V4/iMelody: bytes tras `END:IMELODY` en IEI `0x0C` o en la carga
  post-UDH.
- A1 SMS Silencioso / Tipo 0 (`TP-PID 0x40`), sin nota de legitimidad;
  puede tener `decoded_text` aunque el terminal no notifique.
- A2 Replace Short Message Type 1–7 (`0x41–0x47`).
- A3 Device Triggering (`0x48`).
- A7 ME Data download (`0x7D`).
- A8 ME De-personalization (`0x7E`).
- C2 UDL declara menos bytes de los existentes (bytes sobrantes como posible
  payload oculto), sin filtro de remitentes de servicio.
- C4 STATUS-REPORT con UDL inconsistente (truncado o con sobrantes) o datos
  sobrantes sin TP-UDL.
- En A1/A2/A3/A7/A8, `analysis.location` es
  `TP-PID (cabecera TPDU)`.
- No portar V2, V3, V5, V6, A4–A6, A9–A10, B1–B6, C1 ni C3.

## Fases de implementación

### Fase 1 — Toolchain y esqueleto

1. Verificar `rustc`, `cargo` y linker MSVC con una compilación mínima.
2. Crear `Cargo.toml`, `src/lib.rs` y el binario con la CLI `extraer`.
3. Configurar lints en `Cargo.toml` y añadir dependencias mínimas.

### Fase 2 — Tests primero y oráculo Python

1. Ejecutar la suite Python sintética (70 tests) y guardar salidas JSON v2 de
   referencia de `extraer` para casos PDU/SMPP, MAP, SGsAP y capturas
   sintéticas.
2. Portar los tests a tests Rust manteniendo trazabilidad con los originales.
3. Documentar en `PORTING.md` el mapa Python → Rust.

### Fase 3 — Librería común

1. Decodificadores GSM: DCS, GSM-7, UCS-2, BCD, UDH y SCTS.
2. Parseo de TPDU, direcciones, SMSC automático, SMPP, GSMTAP,
   SCTP/M3UA/SCCP/TCAP/MAP y SGsAP/DTAP/RP.
3. Lectura incremental de PCAP/PCAPNG con filtrado de tráfico no SMS y
   reensamblado de fragmentos SCTP.

### Fase 4 — Detector y extractor

1. Implementar V1, V4/iMelody, A1, A2, A3, A7, A8, C2 y C4.
2. Implementar la extracción de payloads ocultos y bytes sobrantes, incluido
   el corte de texto visible en `END:IMELODY`.
3. Implementar `parse_validation` mínimo, prioridad de vector principal y
   `analysis.location` corregido para A3/A7/A8.

### Fase 5 — CLI, JSON y consola

1. Escaneo de carpeta `--dir`/`--carpeta` con valor por defecto `capturas/`;
   `--file` obsoleto, `--pdu` y `--smsc`.
2. `--jobs auto|N` (auto por defecto) con orden determinista.
3. `--only` y `filter` solo en la raíz; totales analizados conservados.
4. Esquema JSON v2 depurado y guardado automático en
   `results/sms_extraer_<timestamp>.json` con colisión `_2`, `_3`…;
   `--output` ruta o carpeta.
5. Sin resultados por `stdout`; errores, avisos y progreso por `stderr`;
   aviso de guardado solo en TTY.
6. Carpeta inexistente/vacía: error por `stderr`, sin JSON y código `1`;
   archivo inválido dentro de carpeta: error en `errors` y código `1`.
7. Sin flags de formato y sin subcomandos adicionales.

### Fase 6 — Verificación

Ejecutar:

```powershell
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

Comparación diferencial Rust vs Python en casos PDU/SMPP, MAP, SGsAP y
capturas sintéticas (PCAP/PCAPNG, GSMTAP, SMPP, SCTP/M3UA/MAP, SGsAP/DTAP), y
pruebas de CLI/JSON/salida sin consola/filtros/códigos de salida.

Comprobaciones mínimas esperadas:

- PDU A1 (`TP-PID=0x40`): ítem con `frame_number: null`, `protocol: "PDU"`,
  `transport: "CLI"`, `location: "TP-PID (cabecera TPDU)"`,
  `parse_validation` con solo tres campos y sin `packet`.
- PDU V4 IEI `0x0C`: `location: "IEI 0x0C (UDH)"`, `decoded_text` cortado
  en `END:IMELODY`, bytes ocultos en `covert_payload_hex`.
- Captura sintética V1: `location: "UDH Reference Number"`, payload de
  referencia en `covert_payload_hex`.
- Captura sintética con A1/A2/A3/A7/A8: todos con
  `location: "TP-PID (cabecera TPDU)"`.
- C2/C4: bytes sobrantes en `covert_payload_hex` y
  `parse_validation.exact_length: false`.
- Carpeta inexistente/vacía: sin JSON, error en `stderr`, código `1`.
- Carpeta con `.pcap` corrupto: JSON con `errors` y código `1`.

### Fase 7 — Documentación

1. Escribir `PORTING.md` con mapeo Python → Rust, mapeo de tests, diferencias
   deliberadas, rarezas preservadas y comandos de verificación.
2. Actualizar `README.md` con compilación Rust, comandos `extraer`,
   `--dir`, `--only`, `--output` y nota de que el resultado solo se guarda
   en JSON.

## Riesgos y puntos a confirmar durante la implementación

- **Linker MSVC**: verificar los Build Tools C++ antes de compilar; `rustup`
  no está en `PATH`.
- **Ruta por defecto `capturas/`**: en Python es relativa a la raíz del
  repositorio, no al cwd; replicar o documentar claramente.
- **Directorio `results/`**: en Python es relativo al cwd; documentar y probar
  desde otro directorio de ejecución.
- **Guardado JSON y colisiones**: preservar sufijo `_2`, `_3` y la semántica
  de `--output` archivo vs carpeta.
- **Errores de carpeta vs archivo**: no guardar JSON si la carpeta no
  existe/está vacía; sí guardar JSON con `errors` si un archivo dentro de una
  carpeta válida está corrupto.
- **Timestamp**: usar hora local con formato `YYYYMMDD_HHMMSS` como Python
  (o documentar la diferencia si se elige UTC).
- **Compatibilidad de etiquetas**: conservar exactamente las etiquetas
  `vector` y `primary_vector` documentadas en `docs/ANOMALIAS_SMS.md`.
