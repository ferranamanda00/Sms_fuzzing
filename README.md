# Sms_fuzzing

Repositorio de contexto para el estudio de campos SMS (3GPP TS 23.040 / 23.038), PDU, técnicas de canal encubierto y fuzzing sobre redes GSM, con detector y extractor forense de capturas.

## Contenido

- **`SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx`** — Documento técnico: catálogo de 25 campos SMS con secuencias TX/RX, las 6 técnicas de canal encubierto del paper de Rafique et al., formas de envío/recepción y reglas de detección.
- **`Conclusiones OpenCode 1.docx`** — Conclusiones sacadas de la bibliografía (canales encubiertos, capacidades y costes de V1–V6). Los tiempos de V1–V6 se atribuyen a la Tabla 2 del paper, con nota sobre las diferencias aritméticas respecto a 10 SMS/min.
- **`capturas/captura_anomalias_sms.pcap`** — Captura de ejemplo con 5 paquetes GSMTAP (UDP/4729) que ilustran V1, V2, V3, V4 y un TP-PID Tipo 0 en SMS-SUBMIT.
- **`references/` (retirada del árbol)** — Las fuentes primarias (7 PDF) se eliminaron del árbol de trabajo en `5878da0`. Siguen recuperables del historial de Git, por ejemplo:
  ```powershell
  git checkout 7f8eb97 -- references
  ```
  Las rutas `references/...` citadas en los DOCX se conservan como referencia bibliográfica.
- **`skills/`** — Skill `3gpp-message-implementation` para implementar mensajes/procedimientos 3GPP en la pila SS7/SIGTRAN, junto con su plantilla de plan y el README del repositorio de skills.
- **`scripts/detect_sms_covert_channels.py`** — Detector de canales ocultos y anomalías SMS/GSM:
  - PCAP clásico (microsegundos/nanosegundos, LE/BE) y PCAPNG (LE/BE, bloques IDB/EPB/SPB).
  - Enlaces Ethernet/VLAN, Linux SLL/SLL2 y raw IP; GSMTAP solo en UDP/4729.
  - Autodetección de prefijo SMSC frente a TPDU pura (`--smsc auto|yes|no`).
  - Disección de SMPP `submit_sm`/`deliver_sm` (incluye `short_message` y `message_payload`).
  - Detección de V1–V6, TP-PID (Tipo 0, reemplazo, descargas ME/SIM, reservados), DCS, UDH/UDHL/IEDL, CSMS y anomalías de longitud UDL.
  - Correlación con estado V5/V6/V2 sin mezclar SMS-SUBMIT sin identidad de emisor.
- **`scripts/extract_covert_payloads.py`** — Extractor forense que reutiliza el parser del detector y muestra los payloads ocultos (V1–V4, iMelody en IEI 0x0C o tras UDH, DCS UCS-2, STATUS-REPORT, PCAPNG y correlaciones V5/V6/V2).
- **`scripts/validate_pdus.py`** — Validador (solo stdlib) de las 29 PDUs del Anexo A, las codificaciones de «mensaje de prueba» y la marca TP-SCTS.
- **`scripts/test_regression.py`** — Suite de regresión (23 tests) que cubre las 29 PDUs, la captura, PCAP/PCAPNG, GSMTAP, SMPP, DCS/UDH/PID, CLI y el extractor.

## Validación y pruebas

```powershell
python scripts/validate_pdus.py
python scripts/test_regression.py
python scripts/detect_sms_covert_channels.py --test
```

## Uso

```powershell
# Analizar la captura de ejemplo (devuelve código 2 si hay anomalías)
python scripts/detect_sms_covert_channels.py --file capturas/captura_anomalias_sms.pcap

# Analizar una PDU hexadecimal individual
python scripts/detect_sms_covert_channels.py --pdu "0041000B914306103254F6000019060804112F0101EDB27B1E569741E432082EAF97C561"

# Extraer payloads ocultos de la captura por defecto
python scripts/extract_covert_payloads.py

# Extraer desde otra captura o PDU
python scripts/extract_covert_payloads.py --file ruta/captura.pcapng
python scripts/extract_covert_payloads.py --pdu "..." --smsc auto
```

Material de consulta y contexto para investigación y pruebas controladas de seguridad en SMS/GSM. Revisar la sección de uso responsable del documento antes de aplicar las técnicas descritas.