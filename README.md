# Sms_fuzzing

Repositorio de contexto para el estudio de campos SMS (3GPP TS 23.040 / 23.038),
PDU, técnicas de canal encubierto y fuzzing sobre redes GSM. Incluye un único
sistema forense de extracción de anomalías SMS en Python (solo biblioteca
estándar).

## Estructura

```text
Sms_fuzzing/
├── README.md
├── .gitignore
├── docs/
│   ├── ANOMALIAS_SMS.md
│   ├── SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx
│   └── Conclusiones OpenCode 1.docx
├── scripts/
│   ├── sms_cli_common.py
│   └── sms_anomaly_detector.py
├── tests/
│   └── test_anomaly_detector.py
├── skills/
│   ├── README.md
│   └── 3gpp-message-implementation/
│       ├── SKILL.md
│       └── plan-template.md
└── migrate_to_rust.md
```

La carpeta `capturas/` (por defecto del comando `extraer`) es opcional: el
usuario puede crearla con sus propios archivos `.pcap`/`.pcapng` o indicar
otra carpeta con `--dir` / `--carpeta`.

## Contenido

- **`docs/ANOMALIAS_SMS.md`** — Documentación técnica de las 9 reglas activas
  (V1, V4/iMelody, A1, A2, A3, A7, A8, C2 y C4): condición exacta, campo/capa,
  fundamento 3GPP, extracción, ejemplos JSON, tabla resumen, etiquetas exactas
  y vectores descartados.
- **`docs/SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx`** — Documento
  técnico de referencia: catálogo de campos SMS con secuencias TX/RX, técnicas
  de canal encubierto y reglas de detección.
- **`docs/Conclusiones OpenCode 1.docx`** — Conclusiones bibliográficas
  (canales encubiertos, capacidades y costes de V1–V6).
- **`scripts/sms_cli_common.py`** — Utilidades comunes (solo biblioteca
  estándar): detección de terminal interactiva, colores ANSI compatibles con
  Windows y `NO_COLOR`, escaneo de carpetas `.pcap`/`.pcapng`, validación de
  cabecera PCAP y utilidades de JSON.
- **`scripts/sms_anomaly_detector.py`** — Único subcomando `extraer`:
  - **Reglas activas**: V1 Single Text SMS (UDH CSMS total=1/seq=1),
    V4/iMelody (padding tras `END:IMELODY` en IEI `0x0C` o en la carga útil
    post-UDH), A1 SMS Silencioso / Tipo 0 (`TP-PID=0x40`), A2 Replace Short
    Message Type 1–7 (`0x41–0x47`), A3 Device Triggering (`0x48`), A7 ME Data
    download (`0x7D`), A8 ME De-personalization (`0x7E`), C2 bytes sobrantes
    tras TP-UD y C4 STATUS-REPORT con UDL inconsistente o datos sobrantes.
  - **Vectores descartados**: no se portan ni detectan V2, V3, V5, V6, A4–A6,
    A9–A10, B1–B6, C1 ni C3. Todas las anomalías se tratan igual, sin niveles
    ni etiquetas de riesgo.
  - **Entradas**: carpeta `capturas/` (por defecto), otra carpeta con
    `--dir`/`--carpeta`, un único archivo con `--file` (alias obsoleto) o una
    PDU hexadecimal con `--pdu`. Soporta PCAP/PCAPNG (clásico
    microsegundos/nanosegundos LE/BE, PCAPNG IDB/EPB/SPB), enlaces
    Ethernet/VLAN, Linux SLL/SLL2 y raw IP, GSMTAP solo en UDP/4729, SMPP
    `submit_sm`/`deliver_sm` (`short_message` y `message_payload`),
    SCTP con reensamblado de fragmentos DATA, M3UA/SCCP/TCAP/MAP, SGsAP/DTAP
    (TS 29.118 TLV y layout legado), autodetección de prefijo SMSC (`--smsc`)
    y parsing de TP-PID, DCS, UDH/UDHL/IEDL, CSMS y UDL.
  - **Extracción**: para V4/iMelody, `analysis.decoded_text` corta el texto
    visible en `END:IMELODY` y los bytes ocultos se exponen aparte en
    `analysis.covert_payload_hex` y `covert_payload_ascii`. V1 expone el
    Reference Number como payload oculto; C2/C4 exponen los bytes sobrantes.
    `analysis.location` usa `IEI 0x0C (UDH)`, `Carga útil post-UDH`,
    `UDH Reference Number`, `Bytes sobrantes tras TP-UD`,
    `Bytes sobrantes tras STATUS-REPORT`, `Campos obligatorios STATUS-REPORT`
    o `TP-PID (cabecera TPDU)` para A1/A2/A3/A7/A8.
  - **Rendimiento**: lectura incremental paquete a paquete (sin cargar el
    archivo completo en memoria); solo se analiza tráfico GSMTAP y SMPP,
    descartando el resto; en carpetas con varios archivos se analiza en
    paralelo con `--jobs auto` (por defecto
    `max(1, min(CPUs lógicas, nº de archivos, 8))`) o `--jobs N`, con orden
    determinista; `--jobs 1` fuerza el modo secuencial.
  - **Progreso**: línea discreta en `stderr` solo si la terminal es
    interactiva; `--progress` lo fuerza y `--no-progress` lo oculta. Nunca se
    escribe en `stdout`.
  - **Filtro por vector**: `--only A1,C2,V4` filtra `items` y `correlation`
    por prefijo de vector conservando los totales analizados; en el JSON se
    añade `filter` solo en la raíz.
  - **Salida JSON en archivo**: sin flags de formato, sin menú interactivo y
    sin resultados por `stdout`. Cada ejecución guarda siempre el JSON en
    `results/sms_extraer_YYYYMMDD_HHMMSS.json` (con sufijo `_2`, `_3`… si hay
    colisión). `--output RUTA` o `--output CARPETA` cambia el destino. El aviso
    de guardado solo se imprime por `stderr` si es una terminal (TTY).
  - **Errores**: carpeta inexistente, vacía o sin `.pcap`/`.pcapng` produce
    error por `stderr`, no guarda JSON y devuelve código `1`. Un archivo
    inválido dentro de una carpeta válida se registra en `errors` y devuelve
    `1`. Una PDU inválida con `--pdu` guarda JSON con `errors` y devuelve `1`.
  - **Códigos de salida**: `0` proceso correcto (con o sin hallazgos) y `1`
    error.
- **`tests/test_anomaly_detector.py`** — Suite de regresión (70 tests
  sintéticos, sin fixtures externos) que cubre parser PCAP/PCAPNG, GSMTAP,
  SMPP, SCTP/M3UA/SCCP/TCAP/MAP, SGsAP/DTAP, DCS/UDH, todas las reglas
  activas y descartadas, extracción, estructura JSON v2, filtro `--only`,
  `--jobs auto`, progreso por `stderr` y códigos de salida.
- **`skills/`** — Skill `3gpp-message-implementation` para implementar
  mensajes/procedimientos 3GPP en una pila SS7/SIGTRAN, junto con su
  plantilla de plan. Las rutas `documentation/`, `tools/` y `src/` que
  menciona pertenecen al proyecto original del que se copió; en este
  repositorio se conserva como referencia metodológica.
- **`migrate_to_rust.md`** — Plan de migración a Rust alineado con el alcance
  actual (solo `extraer`, JSON v2 depurado).

## Esquema JSON v2

`schema_version` vale `"2.0"`. El payload se guarda automáticamente en
`results/sms_extraer_<timestamp>.json` (salvo que `--output` indique otro
destino) y no se imprime por consola.

### Raíz (carpeta o archivo)

```json
{
  "tool": "sms_anomaly_detector",
  "schema_version": "2.0",
  "directory": "capturas",
  "files": [],
  "summary": {
    "files": 0,
    "files_with_findings": 0,
    "pdus_analyzed": 0,
    "items": 0,
    "correlated_anomalies": 0,
    "packets_read": 0,
    "sms_candidates": 0
  },
  "metadata": {"smsc_mode": "auto"},
  "errors": []
}
```

- En `--pdu` la raíz incluye `pdu`, `items`, `correlation`, `summary`,
  `metadata` y `errors`; `summary` tiene `files`,
  `files_with_findings`, `pdus_analyzed`, `items` y
  `correlated_anomalies`.
- En `--file` la raíz incluye `file` y `directory: null`, además de
  `files`.
- `filter` solo aparece en la raíz cuando se pasa `--only`; `metadata`
  solo contiene `smsc_mode`.
- `errors` raíz = errores de ejecución/carga; `errors` por archivo = errores
  de parseo por paquete/PDU con `{"frame_number": N, "error": "..."}`.
- Solo aparecen archivos/ítems con hallazgos o errores de parseo; los totales
  analizados se conservan en `summary`.

### Ítem extraído

```json
{
  "frame_number": 4,
  "protocol": "GSMTAP",
  "transport": "UDP/4729",
  "tpdu": {
    "message_type": "SMS-DELIVER",
    "tp_pid": "0x00",
    "tp_dcs": "0x04",
    "tp_udl": 23,
    "tp_udl_unit": "octets",
    "tp_udhi": true,
    "tp_sri": false,
    "tp_oa": "+34600123456",
    "tp_da": "",
    "tp_ra": "",
    "sca": ""
  },
  "parse_validation": {
    "exact_length": true,
    "expected_bytes": 23,
    "actual_bytes": 23
  },
  "analysis": {
    "primary_vector": "V4 · Melodious Sound (Padding tras END:IMELODY)",
    "location": "Carga útil post-UDH",
    "mechanism": "3 bytes ocultos tras END:IMELODY en Carga útil post-UDH.",
    "covert_payload_hex": "414243",
    "covert_payload_ascii": "ABC",
    "decoded_text": "END:IMELODY"
  },
  "anomalies": [
    {
      "vector": "V4 · Melodious Sound (Padding tras END:IMELODY)",
      "details": "Detectados 3 bytes ocultos tras el footer iMelody en Carga Útil post-UDH: 0x414243"
    }
  ]
}
```

- No existe el campo `packet`: el identificador es `frame_number` (1-based
  por frame/registro PCAP; `null` con `--pdu`). `protocol` y `transport`
  son campos estructurados separados (por ejemplo `GSMTAP` / `UDP/4729`,
  `MAP/mt-forwardSM` / `SCTP/2957->2945`, `SMPP` / `TCP/2775`, o
  `PDU` / `CLI`). Los textos `details` pueden citar `Paquete #N` sin
  corchetes.
- `tpdu` usa nombres normativos 3GPP TS 23.040/23.038: `message_type`
  (TP-MTI), `tp_pid` (TP-PID), `tp_dcs` (TP-DCS), `tp_udl` (TP-UDL),
  `tp_udl_unit` (`septets` en 7-bit, `octets` en el resto), `tp_udhi`
  (TP-UDHI), `tp_mr` (TP-MR), `tp_sri` (TP-SRI), `tp_srr` (TP-SRR),
  `tp_mms` (TP-MMS), `tp_oa` (TP-OA), `tp_da` (TP-DA), `tp_ra` (TP-RA) y
  `sca` (TP-SC-Address). Los campos no aplicables al MTI se omiten o quedan
  vacíos.
- `parse_validation` contiene **solo** `exact_length`, `expected_bytes` y
  `actual_bytes`. No incluye confianza, ruta de parseo, fuente ni modo SMSC.
- `analysis.primary_vector` prioriza
  `V4 > V1 > A1/A2/A3/A7/A8 > C2/C4 > otras`; `anomalies` conserva todos los
  vectores aplicables. En V4/iMelody el texto visible se corta en
  `END:IMELODY` y el payload oculto se expone aparte.
- `analysis.location` de A1, A2, A3, A7 y A8 es siempre
  `TP-PID (cabecera TPDU)`.

## Uso

```powershell
# Extraer de la carpeta por defecto (capturas/)
python scripts/sms_anomaly_detector.py extraer

# Extraer de otra carpeta
python scripts/sms_anomaly_detector.py extraer --dir capturas

# Análisis paralelo por archivos (--jobs auto por defecto; --jobs 1 = secuencial)
python scripts/sms_anomaly_detector.py extraer --dir capturas --jobs auto
python scripts/sms_anomaly_detector.py extraer --dir capturas --jobs 2

# Progreso forzado u oculto (por defecto solo en terminal interactiva)
python scripts/sms_anomaly_detector.py extraer --dir capturas --progress
python scripts/sms_anomaly_detector.py extraer --dir capturas --no-progress

# Destino del JSON y filtro de hallazgos por vector
python scripts/sms_anomaly_detector.py extraer --dir capturas --output results/mi_escaneo.json
python scripts/sms_anomaly_detector.py extraer --dir capturas --only V4,C2

# Un único archivo (--file es alias obsoleto)
python scripts/sms_anomaly_detector.py extraer --file capturas/ejemplo.pcap

# Una PDU hexadecimal individual
python scripts/sms_anomaly_detector.py extraer --pdu "0041000B914306103254F600000441424344" --smsc auto
```

El resultado se guarda siempre en JSON y no se imprime en consola; por
defecto se escribe en `results/sms_extraer_YYYYMMDD_HHMMSS.json` (o en la
ruta/carpeta de `--output`). La ruta guardada solo se anuncia por `stderr`
cuando `stderr` es una terminal. Si la carpeta de capturas no existe o no
contiene `.pcap`/`.pcapng`, el error va a `stderr`, no se guarda JSON y se
devuelve `1`.

## Validación y pruebas

```powershell
# Suite completa (70 tests sintéticos)
python -m unittest discover -s tests -p "test_*.py"
# o directamente:
python tests/test_anomaly_detector.py
```

Material de consulta y contexto para investigación y pruebas controladas de
seguridad en SMS/GSM. Revisar la sección de uso responsable del documento
antes de aplicar las técnicas descritas.
