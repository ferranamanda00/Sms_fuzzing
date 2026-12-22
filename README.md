# Sms_fuzzing

Repositorio de contexto para el estudio de campos SMS (3GPP TS 23.040 / 23.038), PDU, técnicas de canal encubierto y fuzzing sobre redes GSM, con un sistema forense único para detectar, extraer y validar.

## Estructura

```text
Sms_fuzzing/
├── README.md
├── .gitignore
├── docs/
│   ├── SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx
│   └── Conclusiones OpenCode 1.docx
├── capturas/
│   ├── captura_anomalias_sms.pcap
│   └── captura_imelody_v4.pcap
├── scripts/
│   ├── sms_cli_common.py
│   └── sms_anomaly_detector.py
├── tests/
│   └── test_anomaly_detector.py
└── skills/
    ├── README.md
    └── 3gpp-message-implementation/
        ├── SKILL.md
        └── plan-template.md
```

## Contenido

- **`docs/SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx`** — Documento técnico: catálogo de 25 campos SMS con secuencias TX/RX, las 6 técnicas de canal encubierto del paper de Rafique et al., formas de envío/recepción y reglas de detección.
- **`docs/Conclusiones OpenCode 1.docx`** — Conclusiones bibliográficas (canales encubiertos, capacidades y costes de V1–V6). Los tiempos de V1–V6 se atribuyen a la Tabla 2 del paper, con nota sobre las diferencias aritméticas respecto a 10 SMS/min.
- **`capturas/captura_anomalias_sms.pcap`** — Captura de ejemplo con 5 paquetes GSMTAP (UDP/4729): V1, V2, V3, V4 y un TP-PID Tipo 0 en SMS-SUBMIT. El detector marca V1, V2, V4, C2 (byte sobrante en el paquete #4) y A1 (TP-PID 0x40 en el paquete #5); V3 se analiza sin anomalía.
- **`capturas/captura_imelody_v4.pcap`** — Captura de ejemplo con 4 paquetes GSMTAP: un iMelody legítimo y tres canales V4 (payload tras `END:IMELODY`, bytes binarios y datos en IEI `0x0C`).
- **`scripts/sms_cli_common.py`** — Utilidades comunes de consola (solo biblioteca estándar): detección de terminal interactiva, colores ANSI compatibles con Windows y `NO_COLOR`, menú con flechas (`JSON` preseleccionado, `Esc` pasa a texto), escaneo de carpetas `.pcap`/`.pcapng`, validación de cabecera PCAP y emisión de JSON.
- **`scripts/sms_anomaly_detector.py`** — Sistema único con parser, detector, extractor y validador. Todas las reglas se tratan igual, sin grupos ni niveles de riesgo:
  - **Canales ocultos / UDH**: V1 Single Text SMS, V2 CSMS Reference Number (con correlación por flujo) y V4/iMelody (padding tras `END:IMELODY` en IEI `0x0C` o en la carga útil post-UDH).
  - **TP-PID especiales**: A1 SMS Silencioso / Tipo 0 (`0x40`, sin nota de legitimidad), A2 Replace Short Message Type 1–7 (`0x41–0x47`), A3 Device Triggering (`0x48`), A7 ME Data download (`0x7D`) y A8 ME De-personalization (`0x7E`).
  - **Anomalías de longitud**: C2 UDL declara menos bytes de los existentes (los bytes sobrantes se muestran como posible payload oculto) y C4 STATUS-REPORT con UDL inconsistente o datos sobrantes.
  - No incluye los vectores descartados V3, V5, V6, A4–A6, A9–A10, B1–B6, C1 ni C3.
  - `detectar`: analiza por defecto la carpeta `capturas/` (todos los `.pcap`/`.pcapng` ordenados por nombre, con detector independiente por archivo) o una carpeta indicada con `--dir`/`--carpeta`; conserva `--file` como alias obsoleto para un único archivo y `--pdu` para una PDU hexadecimal. Soporta PCAP/PCAPNG (clásico microsegundos/nanosegundos LE/BE, PCAPNG IDB/EPB/SPB), enlaces Ethernet/VLAN, Linux SLL/SLL2 y raw IP, GSMTAP solo en UDP/4729, SMPP `submit_sm`/`deliver_sm` (`short_message` y `message_payload`), autodetección de prefijo SMSC y parsing de TP-PID, DCS, UDH/UDHL/IEDL, CSMS y UDL.
  - **Rendimiento y capturas grandes**: lectura incremental paquete a paquete (PCAP/PCAPNG y volcados hex, sin cargar el archivo completo en memoria); solo se analiza tráfico GSMTAP (UDP/4729) y SMPP (TCP/2775/3550), descartando el resto sin intentar interpretarlo como PDU; en carpetas con varios archivos se analizan en paralelo con `--jobs N` (por defecto **2**; `--jobs 1` fuerza el modo secuencial) manteniendo el orden de salida. En modo texto los registros se liberan tras imprimirse y solo se conservan totales. El progreso (archivo/porcentaje) se muestra de forma discreta en **stderr** cuando la terminal es interactiva; `--progress` lo fuerza y `--no-progress` lo oculta. En TTY se reescribe una sola línea y al terminar se limpia; nunca escribe en stdout, por lo que no rompe la salida JSON.
  - `extraer`: extrae payloads ocultos de V1, V2, V4/iMelody y bytes sobrantes de C2/C4 desde la carpeta `capturas/`, otra carpeta, un archivo o una PDU, con soporte de UCS-2, STATUS-REPORT y correlación V2. El `TEXTO VISIBLE` se corta en `END:IMELODY` cuando hay padding oculto, que se muestra aparte en `PAYLOAD HEX` y `PAYLOAD ASCII`. Todos los hallazgos usan el mismo bloque (`PACKET / PDU`, `VECTOR CANAL`, `UBICACIÓN`, `PAYLOAD HEX`, `PAYLOAD ASCII`, `TEXTO VISIBLE`); en JSON, `location` indica `IEI 0x0C (UDH)`, `Carga útil post-UDH`, `UDH Reference Number`, `Bytes sobrantes tras TP-UD`, `Bytes sobrantes tras STATUS-REPORT` o `TP-PID (cabecera TPDU)`.
  - `validar`: comprueba las 29 PDUs del Anexo A, las codificaciones de «mensaje de prueba» y la marca TP-SCTS del DOCX técnico.
  - `autotest`: ejecuta las pruebas internas de todas las reglas.
  - Solo se listan los paquetes y archivos con hallazgos; los paquetes sin anomalías no aparecen en la salida (los totales analizados siguen en el resumen), para que el resultado siga siendo corto con muchas capturas.
  - Salida JSON con `--json` (solo JSON válido por stdout) o texto con `--no-json`; sin flags y en terminal interactiva muestra un menú con flechas (`JSON` preseleccionado, `Enter` confirma). En pipes/tests no pregunta y usa texto. `detectar`, `extraer` y `validar` aceptan `--json`/`--no-json`. Códigos de salida: `0` sin anomalías, `2` con anomalías, `1` error. Con `--json`, los diagnósticos y el progreso van a stderr.
- **`tests/test_anomaly_detector.py`** — Suite de regresión única (79 tests) que cubre las 29 PDUs, ambas capturas, PCAP/PCAPNG, GSMTAP, SMPP, DCS/UDH, todas las reglas V1/V2/V4/A1/A2/A3/A7/A8/C2/C4, lectura incremental, filtrado de tráfico no SMS, CLI por carpeta/archivo/PDU, `--jobs`, progreso por stderr sin romper JSON, salida JSON, menú con flechas, extracción y comprobaciones de que los vectores descartados no aparecen.
- **`skills/`** — Skill `3gpp-message-implementation` para implementar mensajes/procedimientos 3GPP en una pila SS7/SIGTRAN, junto con su plantilla de plan. Las rutas `documentation/`, `tools/` y `src/` que menciona pertenecen al proyecto original del que se copió; en este repositorio se conserva como referencia metodológica.
- **`references/` (retirada del árbol)** — Las fuentes primarias (7 PDF) se eliminaron del árbol de trabajo en `5878da0`. Siguen recuperables del historial de Git, por ejemplo:
  ```powershell
  git checkout 7f8eb97 -- references
  ```
  Las rutas `references/...` citadas en los DOCX se conservan como referencia bibliográfica.

## Validación y pruebas

```powershell
python scripts/sms_anomaly_detector.py validar
python scripts/sms_anomaly_detector.py autotest
python tests/test_anomaly_detector.py
# o toda la suite:
python -m unittest discover -s tests -p "test_*.py"
```

## Uso

```powershell
# Analizar la carpeta de capturas del repositorio (por defecto: capturas/)
python scripts/sms_anomaly_detector.py detectar

# Analizar otra carpeta de capturas
python scripts/sms_anomaly_detector.py detectar --dir capturas

# Análisis paralelo por archivos (2 jobs por defecto; --jobs 1 = secuencial)
python scripts/sms_anomaly_detector.py detectar --dir capturas --jobs 2
python scripts/sms_anomaly_detector.py extraer --dir capturas --jobs 2

# Forzar u ocultar el progreso (por defecto solo se muestra en terminal interactiva)
python scripts/sms_anomaly_detector.py detectar --dir capturas --progress
python scripts/sms_anomaly_detector.py detectar --dir capturas --no-progress

# Forzar salida JSON (solo JSON válido por stdout)
python scripts/sms_anomaly_detector.py detectar --dir capturas --json

# Forzar salida de texto
python scripts/sms_anomaly_detector.py detectar --no-json

# Analizar un único archivo (alias obsoleto --file)
python scripts/sms_anomaly_detector.py detectar --file capturas/captura_anomalias_sms.pcap

# Analizar una PDU hexadecimal individual
python scripts/sms_anomaly_detector.py detectar --pdu "0041000B914306103254F6000019060804112F0101EDB27B1E569741E432082EAF97C561"

# Validar el DOCX técnico (también admite --json)
python scripts/sms_anomaly_detector.py validar

# Extraer payloads ocultos de la carpeta por defecto
python scripts/sms_anomaly_detector.py extraer
python scripts/sms_anomaly_detector.py extraer --dir capturas --json

# Extraer desde otra captura, carpeta o PDU
python scripts/sms_anomaly_detector.py extraer --file capturas/captura_imelody_v4.pcap
python scripts/sms_anomaly_detector.py extraer --pdu "..." --smsc auto

# Pruebas internas de todas las reglas
python scripts/sms_anomaly_detector.py autotest
```

En terminal interactiva, si no se pasa `--json` ni `--no-json`, se muestra un menú con flechas: `JSON` queda preseleccionado (`Enter` confirma), `↑/↓` cambia la opción y `Esc` usa texto legible. En pipes, tests o ejecuciones no interactivas se usa texto sin preguntar. Los colores se desactivan automáticamente con `NO_COLOR` o cuando la salida no es una terminal. El progreso se muestra en stderr solo en terminal interactiva; con `--json --progress` o al redirigir stderr se puede ver sin mezclarlo con el JSON de stdout.

Material de consulta y contexto para investigación y pruebas controladas de seguridad en SMS/GSM. Revisar la sección de uso responsable del documento antes de aplicar las técnicas descritas.
