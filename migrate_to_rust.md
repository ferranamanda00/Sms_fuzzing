# Plan de migración a Rust

Migración de los detectores SMS/GSM a Rust manteniendo los scripts Python en paralelo como referencia y oráculo de verificación.

## Decisiones confirmadas

- Reescritura completa en Rust de ambos detectores, incluyendo todos sus subcomandos.
- Salida JSON opcional: menú interactivo con flechas (valor inicial **JSON**, Enter confirma) y flags `--json` / `--no-json`.
- Estilo de consola discreto: solo colores, símbolos y texto alineado, sin cajas, tablas ni spinners.
- El argumento de capturas pasa de archivo individual a carpeta; por defecto se usa la carpeta del repositorio `capturas/`.
- Los scripts y tests Python actuales se conservan en paralelo sin modificar.
- No se portan las detecciones descartadas (V3, V5, V6, A4–A6, A9–A10, B1–B6, C1, C3).

## Estado actual

- `scripts/sms_main_anomaly_detector.py`: detecta V1, V2 y V4/iMelody; subcomandos `detectar`, `extraer`, `validar` y `autotest`.
- `scripts/sms_secondary_anomaly_detector.py`: detecta A1, A2, A3, A7, A8, C2 y C4; subcomandos `detectar` y `autotest`.
- `tests/test_main_anomaly_detector.py` y `tests/test_secondary_anomaly_detector.py`: 53 tests en total.
- Capturas de ejemplo en `capturas/`:
  - `captura_anomalias_sms.pcap`
  - `captura_imelody_v4.pcap`
- Toolchain Rust pendiente: no están instalados `rustc`, `cargo` ni `rustup`; hay que verificar/instalar los Build Tools de Visual Studio con el workload C++.

## Prerrequisitos

1. Instalar Rust estable con `rustup` (target `x86_64-pc-windows-msvc`).
2. Verificar o instalar **Visual Studio Build Tools** con "Desktop development with C++" para disponer del linker MSVC.
3. Comprobar la instalación con:
   - `rustc --version`
   - `cargo --version`
   - compilación de un proyecto mínimo.

## Estructura del proyecto Rust

Crate único en la raíz del repositorio, con librería compartida y dos binarios:

```text
Cargo.toml
src/
  lib.rs
  pcap.rs          # PCAP clásico, PCAPNG, enlaces, GSMTAP y SMPP
  gsm.rs           # DCS, GSM-7, UCS-2, BCD, UDH y SCTS
  sms.rs           # Parseo común de TPDU y modelos de datos
  main_detector.rs # V1, V2, V4, extracción y validación DOCX
  secondary.rs     # A1, A2, A3, A7, A8, C2 y C4
  cli.rs           # Escaneo de carpeta, salida texto/JSON, prompt y códigos de salida
  bin/
    sms_main_anomaly_detector.rs
    sms_secondary_anomaly_detector.rs
tests/
  rust_*.rs        # Tests Rust; conviven con los tests Python .py existentes
PORTING.md
```

### Dependencias previstas

- `clap` para la CLI.
- `serde` y `serde_json` para JSON.
- `thiserror` para errores de librería y `anyhow` en los binarios.
- `zip` y un parser XML ligero (`quick-xml` o `roxmltree`) para portar `validar` del DOCX.
- `cliclack` para el menú interactivo de selección.
- `owo-colors` (o `console`) para colores y detección de soporte de terminal.
- No se usan `comfy-table` ni `indicatif`: el estilo elegido es discreto, sin tablas ni spinners.
- Parsers de PCAP/PCAPNG/GSMTAP/SMPP propios con slices, sin `unsafe`, reutilizando la lógica ya probada.

## Interfaz CLI

### Detección y extracción por carpeta

- Sustituir `--file <archivo>` por `--dir <CARPETA>` (alias `--carpeta`).
- Valor por defecto: `capturas` (carpeta de capturas del repositorio).
- Leer todos los archivos `.pcap` y `.pcapng` de la carpeta, ordenados por nombre; ignorar el resto de archivos.
- Procesar cada archivo por separado: la correlación V2 se reinicia por archivo para no mezclar capturas.
- Mostrar resultados por archivo y un resumen global.
- Mantener `--pdu "<hex>"` para analizar una PDU individual.
- Carpeta inexistente, vacía o archivo inválido: error claro y código de salida `1`.
- Códigos de salida:
  - `0`: sin anomalías/alertas.
  - `2`: con anomalías/alertas.
  - `1`: error de archivo, carpeta o PDU.

### Salida JSON y consola interactiva

- `--json`: fuerza la salida JSON por stdout.
- `--no-json`: fuerza la salida en texto.
- Sin flags y en terminal interactiva (`stdin` y `stdout` son TTY): mostrar un **menú con flechas** (`cliclack::select`):

  ```text
  ◆ ¿Cómo quieres los resultados?
    ❯ JSON
      Texto legible
  ```

  - Flechas ↑/↓ para moverse y Enter para confirmar.
  - La opción inicial es **JSON**, por lo que pulsar Enter sin moverse devuelve JSON.
  - `Esc` cancela el menú y se usa el modo texto para no bloquear el flujo.
- En modo no interactivo (tests, pipes) o con `--json` / `--no-json`: no se pregunta nada; el valor por defecto es texto.
- Con `--json`, stdout debe contener solo JSON válido; los diagnósticos van a stderr.

### Estilo del informe de texto (discreto)

- Sin cajas decorativas, sin tablas con bordes y sin spinners.
- Colores y símbolos: encabezados en cian, rutas atenuadas, `ALTO`/`CRÍTICO` en rojo, `MEDIO` en amarillo, `✓` en verde y errores en rojo.
- Colores desactivados automáticamente si no hay terminal interactiva o si existe `NO_COLOR`.

Ejemplo:

```text
SMS Anomaly Detector · Principal (V1 · V2 · V4/iMelody)
Directorio: capturas

captura_anomalias_sms.pcap — 5 PDUs, 3 anomalías
  #1  V1  ALTO     ...
  #2  V2  CRÍTICO  ...
  #3  V4  ALTO     ...

captura_imelody_v4.pcap — 4 PDUs, 0 anomalías
  ✓ Sin anomalías

Resumen: 2 archivos · 9 PDUs · 3 anomalías (ALTO/CRÍTICO: 3 · MEDIO: 0)
```

Esquema previsto:

```json
{
  "tool": "sms_main_anomaly_detector",
  "mode": "detectar",
  "directory": "capturas",
  "files": [
    {
      "path": "capturas/captura_anomalias_sms.pcap",
      "pdus_analyzed": 5,
      "anomalies": [],
      "summary": { "total": 3, "medium": 0, "high_critical": 3 }
    }
  ],
  "summary": {
    "files": 2,
    "pdus_analyzed": 9,
    "anomalies_total": 3,
    "medium": 0,
    "high_critical": 3
  },
  "errors": []
}
```

`extraer` y `validar` tendrán su propio campo de resultados dentro del mismo estilo JSON.

## Subcomandos a portar

### `sms_main_anomaly_detector`

- `detectar`: análisis de capturas o `--pdu`, detección de V1, V2 y V4/iMelody.
- `extraer`: extracción de payloads ocultos V1, V2 y V4.
- `validar`: validación de las 29 PDUs del DOCX técnico, codificaciones y marca TP-SCTS.
- `autotest`: pruebas internas del detector.

### `sms_secondary_anomaly_detector`

- `detectar`: análisis de capturas o `--pdu`, detección de:
  - A1 SMS Silencioso / Tipo 0 (`TP-PID 0x40`).
  - A2 Replace Short Message Type 1–7 (`0x41–0x47`).
  - A3 Device Triggering (`0x48`).
  - A7 ME Data download (`0x7D`).
  - A8 ME De-personalization (`0x7E`).
  - C2 UDL con bytes sobrantes.
  - C4 STATUS-REPORT con UDL inconsistente o datos sobrantes.
- `autotest`: pruebas internas del detector.

## Fases de implementación

### Fase 1 — Toolchain y esqueleto

1. Instalar y verificar `rustup`, `cargo`, `rustc` y el linker MSVC.
2. Crear `Cargo.toml`, `src/lib.rs` y los dos binarios vacíos con la CLI base.
3. Configurar lints en `Cargo.toml` y añadir dependencias mínimas.

### Fase 2 — Tests primero y oráculo Python

1. Portar los 53 tests actuales a tests Rust manteniendo la trazabilidad con los originales.
2. Guardar salidas de referencia de los scripts Python sobre `capturas/`.
3. Documentar en `PORTING.md` el mapa Python → Rust.

### Fase 3 — Librería común

1. Decodificadores GSM: DCS, GSM-7, UCS-2, BCD, UDH y SCTS.
2. Parseo de TPDU, direcciones, SMSC automático, SMPP y GSMTAP.
3. Lectura de PCAP clásico (microsegundos/nanosegundos LE/BE), PCAPNG (IDB/EPB/SPB), enlaces Ethernet/VLAN/Linux SLL/SLL2/raw IP, GSMTAP UDP/4729 y SMPP TCP 2775/3550.

### Fase 4 — Detector principal

1. Implementar V1, V2 y V4/iMelody y la correlación de flujo V2.
2. Implementar el extractor de payloads ocultos.
3. Portar `validar` del DOCX.
4. Portar `autotest`.

### Fase 5 — Detector secundario

1. Implementar las reglas A1, A2, A3, A7, A8, C2 y C4.
2. Portar `autotest`.

### Fase 6 — CLI común y salida

1. Escaneo de carpeta `--dir` con valor por defecto `capturas`.
2. Salida en texto y JSON.
3. Menú interactivo con flechas (opción inicial JSON, Enter confirma) y flags `--json` / `--no-json`.
4. Informe de texto discreto con colores y símbolos, respetando `NO_COLOR` y salidas no interactivas.
5. Códigos de salida y manejo de errores por archivo.

### Fase 7 — Verificación

Ejecutar:

```powershell
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

Comparación diferencial Rust vs Python en ambas capturas y en casos PDU/SMPP.

Resultados esperados:

- Detector principal sobre `captura_anomalias_sms.pcap`: 3 anomalías (0 MEDIO, 3 ALTO/CRÍTICO).
- Detector principal sobre `captura_imelody_v4.pcap`: 0 anomalías.
- Detector secundario sobre `captura_anomalias_sms.pcap`: 2 alertas MEDIO (C2 en paquete #4, A1 en #5).
- Detector secundario sobre `captura_imelody_v4.pcap`: 0 alertas.
- Los 53 tests Python existentes deben seguir pasando sin cambios.

### Fase 8 — Documentación

1. Escribir `PORTING.md` con:
   - mapeo de funciones y tipos Python → Rust;
   - mapeo de tests;
   - diferencias deliberadas (carpeta por defecto, JSON, errores);
   - rarezas preservadas;
   - comandos de verificación y resultados.
2. Actualizar `README.md` con:
   - compilación Rust;
   - nuevos comandos y ejemplos con `--dir` y `--json`;
   - explicación de que los scripts Python se mantienen en paralelo.

## Riesgos y puntos a confirmar durante la implementación

- **Toolchain MSVC**: si los Build Tools C++ no están completos, instalar el workload antes de compilar.
- **Ruta por defecto `capturas`**: se resolverá relativa al directorio de ejecución; documentar que debe ejecutarse desde la raíz del repositorio o pasar `--dir`.
- **Formato exacto de salida en texto**: discreto y alineado por archivo; los tests verificarán contenido y códigos de salida, no necesariamente cada espacio ni los códigos de color.
- **Archivos inválidos en una carpeta**: se registrarán en `errors`, se seguirá con el resto y el proceso devolverá código `1`.
- **Validación DOCX en Rust**: requiere leer `word/document.xml` del ZIP; se mantendrán las mismas comprobaciones que el validador Python.
