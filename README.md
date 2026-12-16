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
│   ├── sms_main_anomaly_detector.py
│   └── sms_secondary_anomaly_detector.py
├── tests/
│   ├── test_main_anomaly_detector.py
│   └── test_secondary_anomaly_detector.py
└── skills/
    ├── README.md
    └── 3gpp-message-implementation/
        ├── SKILL.md
        └── plan-template.md
```

## Contenido

- **`docs/SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx`** — Documento técnico: catálogo de 25 campos SMS con secuencias TX/RX, las 6 técnicas de canal encubierto del paper de Rafique et al., formas de envío/recepción y reglas de detección.
- **`docs/Conclusiones OpenCode 1.docx`** — Conclusiones bibliográficas (canales encubiertos, capacidades y costes de V1–V6). Los tiempos de V1–V6 se atribuyen a la Tabla 2 del paper, con nota sobre las diferencias aritméticas respecto a 10 SMS/min.
- **`capturas/captura_anomalias_sms.pcap`** — Captura de ejemplo con 5 paquetes GSMTAP (UDP/4729): V1, V2, V3, V4 y un TP-PID Tipo 0 en SMS-SUBMIT. El detector filtrado solo marca V1, V2 y V4; V3 y el TP-PID se analizan sin alerta.
- **`capturas/captura_imelody_v4.pcap`** — Captura de ejemplo con 4 paquetes GSMTAP: un iMelody legítimo y tres canales V4 (payload tras `END:IMELODY`, bytes binarios y datos en IEI `0x0C`).
- **`scripts/sms_main_anomaly_detector.py`** — Sistema único con parser, detector, extractor y validador:
  - `detectar`: analiza capturas PCAP/PCAPNG (clásico microsegundos/nanosegundos LE/BE, PCAPNG IDB/EPB/SPB), enlaces Ethernet/VLAN, Linux SLL/SLL2 y raw IP, GSMTAP solo en UDP/4729, SMPP `submit_sm`/`deliver_sm` (`short_message` y `message_payload`), PDUs hexadecimales, autodetección de prefijo SMSC y detección filtrada de canales ocultos V1, V2 y V4 (iMelody), con parsing de TP-PID, DCS, UDH/UDHL/IEDL, CSMS y UDL.
  - `extraer`: extrae payloads ocultos de V1, V2 y V4 (iMelody en IEI `0x0C` o tras UDH), con soporte de UCS-2, STATUS-REPORT y correlación V2.
  - `validar`: comprueba las 29 PDUs del Anexo A, las codificaciones de «mensaje de prueba» y la marca TP-SCTS del DOCX técnico.
  - `autotest`: ejecuta las pruebas internas del detector.
- **`scripts/sms_secondary_anomaly_detector.py`** — Detector complementario con las reglas acordadas que no cubre `sms_main_anomaly_detector.py`:
  - **TP-PID especiales**: A1 SMS Silencioso / Tipo 0 (`0x40`, ALTO en DELIVER y MEDIO en SUBMIT/STATUS-REPORT, sin nota de legitimidad), A2 Replace Short Message Type 1–7 (`0x41–0x47`), A3 Device Triggering (`0x48`), A7 ME Data download (`0x7D`) y A8 ME De-personalization (`0x7E`).
  - **Anomalías de longitud**: C2 UDL declara menos bytes de los existentes (muestra los bytes sobrantes como posible payload oculto) y C4 STATUS-REPORT con UDL inconsistente o datos sobrantes (ALTO si falta contenido, MEDIO si sobran bytes o no se declara TP-UDL).
  - Reutiliza de `sms_main_anomaly_detector.py` el soporte de PCAP/PCAPNG, GSMTAP, SMPP, direcciones, DCS y decodificación. Subcomandos: `detectar --file`, `detectar --pdu`, `--smsc auto|yes|no` y `autotest`. Códigos de salida: `0` sin alertas, `2` con alertas, `1` error.
  - No incluye V1/V2/V4 (script principal) ni los vectores descartados V3/V5/V6, A4–A6, A9–A10, B1–B6, C1 ni C3.
- **`tests/test_main_anomaly_detector.py`** — Suite de regresión (24 tests) que cubre las 29 PDUs, ambas capturas, PCAP/PCAPNG, GSMTAP, SMPP, DCS/UDH, CLI, extracción y que V3/V5/V6/TP-PID no generan alertas.
- **`tests/test_secondary_anomaly_detector.py`** — Suite del detector complementario (29 tests): casos positivos de A1/A2/A3/A7/A8/C2/C4 (incluido A1 en DELIVER/SUBMIT/STATUS-REPORT y SMPP), capturas de ejemplo y comprobaciones de que los vectores descartados y V1/V2/V4 no alertan.
- **`skills/`** — Skill `3gpp-message-implementation` para implementar mensajes/procedimientos 3GPP en una pila SS7/SIGTRAN, junto con su plantilla de plan. Las rutas `documentation/`, `tools/` y `src/` que menciona pertenecen al proyecto original del que se copió; en este repositorio se conserva como referencia metodológica.
- **`references/` (retirada del árbol)** — Las fuentes primarias (7 PDF) se eliminaron del árbol de trabajo en `5878da0`. Siguen recuperables del historial de Git, por ejemplo:
  ```powershell
  git checkout 7f8eb97 -- references
  ```
  Las rutas `references/...` citadas en los DOCX se conservan como referencia bibliográfica.

## Validación y pruebas

```powershell
python scripts/sms_main_anomaly_detector.py validar
python scripts/sms_main_anomaly_detector.py autotest
python scripts/sms_secondary_anomaly_detector.py autotest
python tests/test_main_anomaly_detector.py
python tests/test_secondary_anomaly_detector.py
# o ambas suites a la vez:
python -m unittest discover -s tests -p "test_*.py"
```

## Uso

```powershell
# Analizar la captura de ejemplo (devuelve código 2 si hay anomalías)
python scripts/sms_main_anomaly_detector.py detectar --file capturas/captura_anomalias_sms.pcap

# Analizar la captura iMelody V4
python scripts/sms_main_anomaly_detector.py detectar --file capturas/captura_imelody_v4.pcap

# Analizar una PDU hexadecimal individual
python scripts/sms_main_anomaly_detector.py detectar --pdu "0041000B914306103254F6000019060804112F0101EDB27B1E569741E432082EAF97C561"

# Extraer payloads ocultos de la captura por defecto
python scripts/sms_main_anomaly_detector.py extraer

# Extraer desde otra captura o PDU
python scripts/sms_main_anomaly_detector.py extraer --file capturas/captura_imelody_v4.pcap
python scripts/sms_main_anomaly_detector.py extraer --file ruta/captura.pcapng
python scripts/sms_main_anomaly_detector.py extraer --pdu "..." --smsc auto

# Detector complementario de vulnerabilidades (A1/A2/A3/A7/A8/C2/C4)
python scripts/sms_secondary_anomaly_detector.py detectar --file capturas/captura_anomalias_sms.pcap
python scripts/sms_secondary_anomaly_detector.py detectar --pdu "0041000B914306103254F600041203260100454E443A494D454C4F445941424344"
python scripts/sms_secondary_anomaly_detector.py detectar --pdu "..." --smsc auto
python scripts/sms_secondary_anomaly_detector.py autotest
```

Material de consulta y contexto para investigación y pruebas controladas de seguridad en SMS/GSM. Revisar la sección de uso responsable del documento antes de aplicar las técnicas descritas.
