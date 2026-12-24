# Anomalías SMS activas

Documento técnico del conjunto de reglas que implementa
`scripts/sms_anomaly_detector.py extraer`. Todas las anomalías se tratan
igual: no hay niveles de riesgo, grupos de gravedad ni etiquetas de
legitimidad. Cada hallazgo se identifica por su etiqueta `vector` y, para
cada ítem extraído, se resume en `analysis.primary_vector`.

## 1. Alcance

Reglas activas:

| ID | Nombre | Campo o estructura inspeccionada |
| --- | --- | --- |
| V1 | Single Text SMS (abuso de UDH en SMS único) | UDH: IEI `0x00` / `0x08` (CSMS) |
| V4 | Melodious Sound / iMelody (padding tras `END:IMELODY`) | UDH IEI `0x0C` y carga útil posterior al UDH |
| A1 | SMS Silencioso / Tipo 0 (`TP-PID=0x40`) | Cabecera TPDU: TP-PID |
| A2 | Replace Short Message Type 1–7 (`TP-PID=0x41–0x47`) | Cabecera TPDU: TP-PID |
| A3 | Device Triggering Short Message (`TP-PID=0x48`) | Cabecera TPDU: TP-PID |
| A7 | ME Data download (`TP-PID=0x7D`) | Cabecera TPDU: TP-PID |
| A8 | ME De-personalization Short Message (`TP-PID=0x7E`) | Cabecera TPDU: TP-PID |
| C2 | Inconsistencia UDL (bytes sobrantes tras TP-UD) | TP-UDL frente a bytes reales de TP-UD |
| C4 | STATUS-REPORT con UDL inconsistente o datos sobrantes | Campos opcionales TP-PI / TP-UDL y bytes finales |

Vectores que **no** forman parte de este detector y no deben alertar:
V2, V3, V5, V6, A4–A6, A9–A10, B1–B6, C1 y C3.

Fuentes de entrada admitidas por `extraer`:

- Capturas PCAP/PCAPNG: GSMTAP (UDP/4729), SMPP (`submit_sm`/`deliver_sm` en
  TCP/2775/3550), SCTP con M3UA/SCCP/TCAP/MAP, y SGsAP/DTAP (TS 29.118).
- Un archivo individual mediante `--file` (alias obsoleto), incluidos
  volcados hexadecimales.
- Una PDU hexadecimal individual mediante `--pdu`, analizada por
  `CovertPayloadExtractor`.

## 2. Conceptos previos

### 2.1 TPDU y campos relevantes

Un TPDU de SMS (3GPP TS 23.040) contiene una cabecera cuyos campos clave para
este detector son:

- **TP-MTI** (`tpdu.message_type`): tipo de mensaje. El detector distingue
  `SMS-DELIVER` (MTI 0), `SMS-SUBMIT` (MTI 1) y `SMS-STATUS-REPORT`
  (MTI 2).
- **TP-PID** (`tpdu.tp_pid`): identificador de protocolo. Determina las
  reglas A1, A2, A3, A7 y A8.
- **TP-DCS** (`tpdu.tp_dcs`): esquema de codificación de datos. Determina
  cómo se interpreta TP-UDL y cómo se decodifica el texto visible.
- **TP-UDL** (`tpdu.tp_udl`): longitud de la carga útil. En 7 bits se
  expresa en septetos y el espacio físico es
  `ceil(TP-UDL * 7 / 8)` bytes; en el resto de codificaciones (8 bits,
  UCS-2, etc.) se expresa en octetos. Si el DCS indica compresión, se toman
  `TP-UDL` bytes.
- **TP-UDHI** (`tpdu.tp_udhi`): indica que TP-UD comienza con un UDH.
- **TP-UD** (`user_data` / `payload`): si `TP-UDHI=1`, los primeros
  `UDHL + 1` bytes son el UDH y el resto es la carga posterior al UDH.

### 2.2 UDH y elementos de información (IE)

El UDH tiene el formato `UDHL | IE1 | IE2 | ...`. Cada IE es
`IEI (1 byte) | IEDL (1 byte) | IED (IEDL bytes)`. El detector comprueba que
la longitud declarada por `UDHL` y `IEDL` sea coherente antes de aplicar
V1 o V4; un UDH malformado no genera alertas (B descartado).

IEs usados por las reglas activas:

- `IEI 0x00`: concatenación de 8 bits; `IED` de 3 bytes:
  `Reference Number (1) | Total (1) | Sequence (1)`.
- `IEI 0x08`: concatenación de 16 bits; `IED` de 4 bytes:
  `Reference Number (2) | Total (1) | Sequence (1)`.
- `IEI 0x0C`: sonido EMS / objeto iMelody. El detector busca el footer
  literal ASCII `END:IMELODY` y bytes posteriores dentro del `IED`.

### 2.3 Validación estructural (`parse_validation`)

Cada ítem incluye exactamente estos tres campos:

| Campo | Significado |
| --- | --- |
| `exact_length` | `true` si los bytes reales de TP-UD coinciden con los esperados según TP-UDL y TP-DCS. |
| `expected_bytes` | Bytes esperados según TP-UDL, TP-DCS (y compresión). En STATUS-REPORT sin TP-UDL es `0`. |
| `actual_bytes` | Bytes realmente presentes para TP-UD (o tras los campos obligatorios en STATUS-REPORT). |

No se incluyen niveles de confianza, rutas de parseo ni modos SMSC dentro de
`parse_validation`; el modo SMSC solo aparece en `metadata.smsc_mode`.

### 2.4 Prioridad del vector principal

`analysis.primary_vector` se elige con la prioridad:

```text
V4 > V1 > A1/A2/A3/A7/A8 > C2/C4 > otras
```

La lista `anomalies` conserva todos los vectores aplicables al ítem. Si un
mensaje combina un TP-PID especial con bytes sobrantes C2/C4, el vector
principal es el TP-PID y los bytes sobrantes se conservan como evidencia
secundaria en `analysis.covert_payload_hex` / `covert_payload_ascii`.

## 3. Fichas de reglas

### V1 · Single Text SMS (Abuso de UDH en SMS Único)

- **Etiqueta `vector` exacta**:
  `V1 · Single Text SMS (Abuso de UDH en SMS Único)`
- **Campo y capa**: UDH dentro de TP-UD (requiere `TP-UDHI=1`).
- **Condición exacta**:
  1. `TP-UDHI=1` y el UDH es válido.
  2. Existe una IE de concatenación:
     - `IEI 0x00` con `IEDL=3`: `Reference` = 1 byte,
       `Total = IED[1]`, `Sequence = IED[2]`; o
     - `IEI 0x08` con `IEDL=4`: `Reference` = 2 bytes,
       `Total = IED[2]`, `Sequence = IED[3]`.
  3. `Total > 0`, `Sequence > 0` y `Sequence <= Total`.
  4. `Total == 1` y `Sequence == 1` (concatenación declarada para un SMS
     que en realidad cabe en un único fragmento).
- **Fundamento**: 3GPP TS 23.040, campo UDH / Information Element
  Concatenated Short Messages (8-bit y 16-bit Reference Number). El campo
  Reference Number no es visible para el usuario y puede transportar bytes
  arbitrarios.
- **Extracción**:
  - Bytes ocultos: `Reference Number` de la IE (1 o 2 bytes). Si no se
    encuentra la IE en el UDH pero el detector registró `csms_info`, se usan
    los bytes de referencia registrados.
  - Se exponen en `analysis.covert_payload_hex` (mayúsculas) y
    `analysis.covert_payload_ascii` (bytes imprimibles o escape `\xNN`).
  - `analysis.location`: `UDH Reference Number`.
  - `analysis.mechanism`: indica los bytes incrustados en el campo
    Reference Number con `total=1, seq=1`.
- **Ejemplo de ítem**:

```json
{
  "frame_number": 1,
  "protocol": "GSMTAP",
  "transport": "UDP/4729",
  "tpdu": {
    "message_type": "SMS-DELIVER",
    "tp_pid": "0x00",
    "tp_dcs": "0x04",
    "tp_udl": 8,
    "tp_udl_unit": "octets",
    "tp_udhi": true
  },
  "parse_validation": {
    "exact_length": true,
    "expected_bytes": 8,
    "actual_bytes": 8
  },
  "analysis": {
    "primary_vector": "V1 · Single Text SMS (Abuso de UDH en SMS Único)",
    "location": "UDH Reference Number",
    "mechanism": "Incrustados 2 bytes secretos en el campo Reference Number del UDH (total=1, seq=1).",
    "covert_payload_hex": "112F",
    "covert_payload_ascii": "\x11/",
    "decoded_text": "hi"
  },
  "anomalies": [
    {
      "vector": "V1 · Single Text SMS (Abuso de UDH en SMS Único)",
      "details": "UDH de CSMS presente en SMS de 1 solo fragmento (total=1, seq=1). Campo referencia oculto: 0x112f"
    }
  ]
}
```

### V4 · Melodious Sound / iMelody (Padding tras END:IMELODY)

- **Etiqueta `vector` exacta**:
  `V4 · Melodious Sound (Padding tras END:IMELODY)`
- **Campos y capas** (dos variantes):
  1. **IEI `0x0C` dentro del UDH**: la IE `0x0C` contiene la secuencia
     literal `END:IMELODY` y existen bytes posteriores al footer dentro del
     mismo `IED`.
  2. **Carga útil posterior al UDH**: tras un UDH válido, la carga posterior
     contiene `END:IMELODY` y existen bytes posteriores al footer.
- **Condición exacta**: footer encontrado con
  `find(b"END:IMELODY")` y longitud restante mayor que cero en cualquiera
  de las dos variantes. No alerta si no hay bytes después del footer.
- **Fundamento**: 3GPP TS 23.040 IEI `0x0C` (EMS Sound / iMelody) y formato
  iMelody. Los reproductores suelen interpretar la melodía hasta
  `END:IMELODY`; los bytes posteriores quedan como padding oculto que no se
  muestra al usuario.
- **Extracción**:
  - Si hay una IE `0x0C` con footer y bytes posteriores:
    - `analysis.location` = `IEI 0x0C (UDH)`.
    - Bytes ocultos = bytes del `IED` posteriores a `END:IMELODY`.
    - `analysis.decoded_text` = contenido visible de la IE hasta
      `END:IMELODY` inclusive.
  - En caso contrario (variante post-UDH):
    - `analysis.location` = `Carga útil post-UDH`.
    - Bytes ocultos = bytes posteriores a `END:IMELODY` en la carga
      posterior al UDH.
    - `analysis.decoded_text` = texto visible del TP-UD cortado en
      `END:IMELODY`.
  - Los bytes ocultos van a `analysis.covert_payload_hex` y
    `analysis.covert_payload_ascii`; nunca se mezclan con el texto visible.
- **Ejemplo de ítem (variante IEI 0x0C)**:

```json
{
  "frame_number": 4,
  "protocol": "GSMTAP",
  "transport": "UDP/4729",
  "tpdu": {
    "message_type": "SMS-DELIVER",
    "tp_pid": "0x00",
    "tp_dcs": "0x04",
    "tp_udl": 24,
    "tp_udl_unit": "octets",
    "tp_udhi": true
  },
  "parse_validation": {
    "exact_length": true,
    "expected_bytes": 24,
    "actual_bytes": 24
  },
  "analysis": {
    "primary_vector": "V4 · Melodious Sound (Padding tras END:IMELODY)",
    "location": "IEI 0x0C (UDH)",
    "mechanism": "3 bytes ocultos tras END:IMELODY en IEI 0x0C (UDH).",
    "covert_payload_hex": "58595A",
    "covert_payload_ascii": "XYZ",
    "decoded_text": "END:IMELODY"
  },
  "anomalies": [
    {
      "vector": "V4 · Melodious Sound (Padding tras END:IMELODY)",
      "details": "Detectados 3 bytes ocultos tras el footer iMelody dentro del IEI 0x0C: 0x58595a"
    }
  ]
}
```

### A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)

- **Etiqueta `vector` exacta**:
  `A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)`
- **Campo y capa**: `TP-PID` en la cabecera del TPDU. Aplica a cualquier
  MTI analizado del TPDU.
- **Condición exacta**: `TP-PID == 0x40`.
- **Fundamento**: 3GPP TS 23.040, valor `0x40` de TP-PID para Short Message
  Type 0 (SMS Silencioso). El terminal confirma la recepción sin mostrar ni
  notificar el mensaje al usuario. En SMS-DELIVER es su uso típico; en
  SMS-SUBMIT o SMS-STATUS-REPORT el detector lo señala igualmente como uso
  inusual. No se emite ninguna nota de legitimidad.
- **Extracción**:
  - `analysis.primary_vector` = etiqueta A1.
  - `analysis.location` = `TP-PID (cabecera TPDU)`.
  - No produce payload oculto por sí misma: `covert_payload_hex` y
    `covert_payload_ascii` quedan vacíos salvo que exista además una
    anomalía C2/C4 con bytes sobrantes.
  - `analysis.decoded_text` conserva el texto decodificado del TP-UD aunque
    el terminal no lo notifique.
  - Detalles por MTI: SMS-DELIVER (Tipo 0), SMS-SUBMIT (uso inusual en MO) o
    SMS-STATUS-REPORT.
- **Ejemplo de ítem**:

```json
{
  "frame_number": 5,
  "protocol": "GSMTAP",
  "transport": "UDP/4729",
  "tpdu": {
    "message_type": "SMS-DELIVER",
    "tp_pid": "0x40",
    "tp_dcs": "0x00",
    "tp_udl": 0,
    "tp_udl_unit": "septets",
    "tp_udhi": false
  },
  "parse_validation": {
    "exact_length": true,
    "expected_bytes": 0,
    "actual_bytes": 0
  },
  "analysis": {
    "primary_vector": "A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)",
    "location": "TP-PID (cabecera TPDU)",
    "mechanism": "",
    "covert_payload_hex": "",
    "covert_payload_ascii": "",
    "decoded_text": ""
  },
  "anomalies": [
    {
      "vector": "A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)",
      "details": "Mensaje Tipo 0 SMS-DELIVER detectado en Paquete #5. El dispositivo confirma la recepción sin mostrar ni notificar el mensaje al usuario."
    }
  ]
}
```

### A2 · Replace Short Message Type 1–7 (TP-PID=0x41–0x47)

- **Etiqueta `vector` exacta**: se construye dinámicamente como
  `A2 · Replace Short Message Type N (TP-PID=0xXX)`, donde
  `N = TP-PID - 0x40` (1 a 7) y `XX` es el PID en hexadecimal de dos
  dígitos. Ejemplos: `A2 · Replace Short Message Type 1 (TP-PID=0x41)`,
  `A2 · Replace Short Message Type 7 (TP-PID=0x47)`.
- **Campo y capa**: `TP-PID` en la cabecera del TPDU.
- **Condición exacta**: `0x41 <= TP-PID <= 0x47`.
- **Fundamento**: 3GPP TS 23.040, valores de TP-PID para Replace Short
  Message Type 1 a 7. Indican al terminal que sustituya un mensaje
  almacenado en la posición indicada.
- **Extracción**:
  - `analysis.location` = `TP-PID (cabecera TPDU)`.
  - Sin payload oculto propio (`covert_payload_hex` vacío salvo C2/C4).
  - El detalle incluye el PID exacto y el identificador del paquete
    (`Paquete #N`).

### A3 · Device Triggering Short Message (TP-PID=0x48)

- **Etiqueta `vector` exacta**:
  `A3 · Device Triggering Short Message (TP-PID=0x48)`
- **Campo y capa**: `TP-PID` en la cabecera del TPDU.
- **Condición exacta**: `TP-PID == 0x48`.
- **Fundamento**: 3GPP TS 23.040, valor `0x48` de TP-PID para Device
  Triggering Short Message (disparo de dispositivos IoT/M2M).
- **Extracción**:
  - `analysis.location` = `TP-PID (cabecera TPDU)`.
  - Sin payload oculto propio (`covert_payload_hex` vacío salvo C2/C4).
  - El detalle indica disparo de dispositivo IoT/M2M y el paquete.

### A7 · ME Data download (TP-PID=0x7D)

- **Etiqueta `vector` exacta**:
  `A7 · ME Data download (TP-PID=0x7D)`
- **Campo y capa**: `TP-PID` en la cabecera del TPDU.
- **Condición exacta**: `TP-PID == 0x7D`.
- **Fundamento**: 3GPP TS 23.040, valor `0x7D` de TP-PID para ME Data
  download (descarga de datos al equipo móvil).
- **Extracción**:
  - `analysis.location` = `TP-PID (cabecera TPDU)`.
  - Sin payload oculto propio (`covert_payload_hex` vacío salvo C2/C4).
  - El detalle incluye `TP-PID=0x7D (ME Data download)` y el paquete.

### A8 · ME De-personalization Short Message (TP-PID=0x7E)

- **Etiqueta `vector` exacta**:
  `A8 · ME De-personalization Short Message (TP-PID=0x7E)`
- **Campo y capa**: `TP-PID` en la cabecera del TPDU.
- **Condición exacta**: `TP-PID == 0x7E`.
- **Fundamento**: 3GPP TS 23.040, valor `0x7E` de TP-PID para ME
  De-personalization Short Message.
- **Extracción**:
  - `analysis.location` = `TP-PID (cabecera TPDU)`.
  - Sin payload oculto propio (`covert_payload_hex` vacío salvo C2/C4).
  - El detalle incluye `TP-PID=0x7E (ME De-personalization)` y el paquete.

### C2 · Inconsistencia UDL (bytes sobrantes tras TP-UD)

- **Etiqueta `vector` exacta**:
  `C2 · Inconsistencia UDL (bytes sobrantes tras TP-UD)`
- **Campo y capa**: `TP-UDL` frente a los bytes reales que siguen a la
  cabecera TPDU. Aplica a `SMS-DELIVER` (MTI 0) y `SMS-SUBMIT` (MTI 1).
- **Condición exacta**:
  1. Se calcula `expected = expected_ud_bytes(TP-DCS, TP-UDL)`:
     `ceil(TP-UDL * 7 / 8)` si el DCS es 7 bits; `TP-UDL` en otro caso
     (o si hay compresión).
  2. `actual = len(raw) - offset_tras_UDL`.
  3. Existen `actual > expected`; los `extra_bytes` son los bytes desde
     `offset + expected` hasta el final.
  4. No se filtra por remitente: cualquier SMS-DELIVER/SMS-SUBMIT que cumpla
     la condición alerta. No alerta si `actual <= expected` (C1 descartado).
- **Fundamento**: 3GPP TS 23.040 (TP-UDL) y TS 23.038 (DCS). El TPDU declara
  una carga útil menor que la realmente transportada; los bytes sobrantes
  pueden constituir un canal encubierto.
- **Extracción**:
  - `analysis.location` = `Bytes sobrantes tras TP-UD` si C2 es el vector
    principal.
  - `covert_payload_hex` / `covert_payload_ascii` = `extra_bytes`.
  - Si coexiste con A1/A2/A3/A7/A8, el vector principal es el `A*` y los
    bytes sobrantes se conservan igualmente en `covert_payload_hex` con un
    `mechanism` que los describe como evidencia secundaria.
- **Ejemplo de ítem**:

```json
{
  "frame_number": 2,
  "protocol": "GSMTAP",
  "transport": "UDP/4729",
  "tpdu": {
    "message_type": "SMS-DELIVER",
    "tp_pid": "0x00",
    "tp_dcs": "0x04",
    "tp_udl": 4,
    "tp_udl_unit": "octets",
    "tp_udhi": false
  },
  "parse_validation": {
    "exact_length": false,
    "expected_bytes": 4,
    "actual_bytes": 5
  },
  "analysis": {
    "primary_vector": "C2 · Inconsistencia UDL (bytes sobrantes tras TP-UD)",
    "location": "Bytes sobrantes tras TP-UD",
    "mechanism": "1 bytes sobrantes fuera del TP-UD.",
    "covert_payload_hex": "44",
    "covert_payload_ascii": "D",
    "decoded_text": "ABCD"
  },
  "anomalies": [
    {
      "vector": "C2 · Inconsistencia UDL (bytes sobrantes tras TP-UD)",
      "details": "UDL declara 4 (4 bytes esperados), pero existen bytes sobrantes (1): 0x44 ('D')."
    }
  ]
}
```

### C4 · STATUS-REPORT con UDL inconsistente o datos sobrantes

- **Etiquetas `vector` exactas** (tres variantes según el caso):
  1. `C4 · STATUS-REPORT con UDL inconsistente (contenido truncado)`
  2. `C4 · STATUS-REPORT con UDL inconsistente (bytes sobrantes)`
  3. `C4 · Datos sobrantes tras STATUS-REPORT sin TP-UDL`
- **Campo y capa**: `SMS-STATUS-REPORT` (MTI 2), campos obligatorios
  SCTS/DT/ST, byte opcional `TP-PI` y campos opcionales `TP-PID`, `TP-DCS`,
  `TP-UDL` / `TP-UD`.
- **Condición exacta**:
  - Se leen los 15 bytes obligatorios posteriores a la dirección. Si no
    existen, el TPDU es inválido y se registra error de parseo.
  - Si quedan bytes, el siguiente es `TP-PI`:
    - bit 0 (`0x01`): hay `TP-PID` opcional;
    - bit 1 (`0x02`): hay `TP-DCS` opcional;
    - bit 2 (`0x04`): hay `TP-UDL` opcional.
  - Si `TP-UDL` está presente:
    - `expected = expected_ud_bytes(TP-DCS, TP-UDL)`.
    - Si `len(user_data) < expected`: variante **contenido truncado**.
    - Si existen bytes tras `expected`: variante **bytes sobrantes**.
  - Si `TP-UDL` no está presente y quedan bytes tras el `TP-PI` (o tras los
    campos opcionales declarados): variante **datos sobrantes tras
    STATUS-REPORT sin TP-UDL**.
  - Un STATUS-REPORT con `TP-PI` y campos coherentes no alerta.
- **Fundamento**: 3GPP TS 23.040, formato de SMS-STATUS-REPORT y `TP-PI`.
  Los bits reservados de TP-PI y las longitudes incoherentes no se usan para
  reglas adicionales (C3 descartado).
- **Extracción**:
  - Si C4 es el vector principal:
    - `analysis.location` = `Bytes sobrantes tras STATUS-REPORT` cuando hay
      `extra_bytes`; `Campos obligatorios STATUS-REPORT` en caso contrario
      (contenido truncado sin bytes extra).
    - `covert_payload_hex` / `covert_payload_ascii` = `extra_bytes` si
      existen; vacíos en contenido truncado.
    - `mechanism` indica el número de bytes sobrantes cuando existen.
- **Ejemplo de ítem (bytes sobrantes tras TP-UD en STATUS-REPORT)**:

```json
{
  "frame_number": 7,
  "protocol": "GSMTAP",
  "transport": "UDP/4729",
  "tpdu": {
    "message_type": "SMS-STATUS-REPORT",
    "tp_pid": "0x00",
    "tp_dcs": "0x04",
    "tp_udl": 2,
    "tp_udl_unit": "octets",
    "tp_udhi": false
  },
  "parse_validation": {
    "exact_length": false,
    "expected_bytes": 2,
    "actual_bytes": 3
  },
  "analysis": {
    "primary_vector": "C4 · STATUS-REPORT con UDL inconsistente (bytes sobrantes)",
    "location": "Bytes sobrantes tras STATUS-REPORT",
    "mechanism": "1 bytes sobrantes fuera del TP-UD.",
    "covert_payload_hex": "5A",
    "covert_payload_ascii": "Z",
    "decoded_text": ""
  },
  "anomalies": [
    {
      "vector": "C4 · STATUS-REPORT con UDL inconsistente (bytes sobrantes)",
      "details": "TP-UDL declara 2 (2 bytes esperados), pero existen 3 bytes; 1 sobrantes: 0x5a ('Z')."
    }
  ]
}
```

## 4. Tabla resumen

| ID | Etiqueta `vector` | Campo/capa | Condición resumida | `analysis.location` | Payload extraído |
| --- | --- | --- | --- | --- | --- |
| V1 | `V1 · Single Text SMS (Abuso de UDH en SMS Único)` | UDH IEI `0x00`/`0x08` | UDH válido, `total=1`, `seq=1` | `UDH Reference Number` | Reference Number (1–2 bytes) |
| V4 | `V4 · Melodious Sound (Padding tras END:IMELODY)` | IEI `0x0C` o post-UDH | Bytes tras `END:IMELODY` | `IEI 0x0C (UDH)` / `Carga útil post-UDH` | Bytes posteriores al footer |
| A1 | `A1 · SMS Silencioso / Tipo 0 (TP-PID=0x40)` | TP-PID | `PID == 0x40` | `TP-PID (cabecera TPDU)` | Ninguno propio |
| A2 | `A2 · Replace Short Message Type N (TP-PID=0xXX)` | TP-PID | `0x41–0x47` | `TP-PID (cabecera TPDU)` | Ninguno propio |
| A3 | `A3 · Device Triggering Short Message (TP-PID=0x48)` | TP-PID | `PID == 0x48` | `TP-PID (cabecera TPDU)` | Ninguno propio |
| A7 | `A7 · ME Data download (TP-PID=0x7D)` | TP-PID | `PID == 0x7D` | `TP-PID (cabecera TPDU)` | Ninguno propio |
| A8 | `A8 · ME De-personalization Short Message (TP-PID=0x7E)` | TP-PID | `PID == 0x7E` | `TP-PID (cabecera TPDU)` | Ninguno propio |
| C2 | `C2 · Inconsistencia UDL (bytes sobrantes tras TP-UD)` | TP-UDL / TP-UD | `actual > expected` en DELIVER/SUBMIT | `Bytes sobrantes tras TP-UD` | Bytes sobrantes |
| C4 | `C4 · STATUS-REPORT con UDL inconsistente (contenido truncado)`; `... (bytes sobrantes)`; `C4 · Datos sobrantes tras STATUS-REPORT sin TP-UDL` | TP-PI / TP-UDL / TP-UD | STATUS-REPORT truncado, con excedente o sin TP-UDL con bytes finales | `Bytes sobrantes tras STATUS-REPORT` / `Campos obligatorios STATUS-REPORT` | Bytes sobrantes si existen |

## 5. Esquema JSON de `extraer`

Raíz (modo carpeta/archivo):

```json
{
  "tool": "sms_anomaly_detector",
  "schema_version": "2.0",
  "directory": "capturas",
  "files": [
    {
      "path": "capturas\ejemplo.pcap",
      "pdus_analyzed": 1,
      "items": [],
      "correlation": [],
      "errors": [],
      "stats": {"packets_read": 1, "sms_candidates": 1}
    }
  ],
  "summary": {
    "files": 1,
    "files_with_findings": 0,
    "pdus_analyzed": 1,
    "items": 0,
    "correlated_anomalies": 0,
    "packets_read": 1,
    "sms_candidates": 1
  },
  "metadata": {"smsc_mode": "auto"},
  "errors": []
}
```

Notas del esquema:

- `schema_version` es `"2.0"`.
- Cada ítem contiene `frame_number`, `protocol`, `transport`, `tpdu`,
  `parse_validation`, `analysis` y `anomalies`. No existe el campo
  `packet`.
- `frame_number` es el número 1-based de frame/registro de captura; en modo
  `--pdu` es `null`.
- `protocol` y `transport` son cadenas separadas (por ejemplo
  `GSMTAP` / `UDP/4729`, `MAP/mt-forwardSM` / `SCTP/2957->2945`, o
  `PDU` / `CLI`). Los detalles pueden citar `Paquete #N` sin corchetes.
- `errors` raíz recoge errores de ejecución/carga (carpeta inexistente,
  archivo de captura con formato inválido, etc.). Los `errors` de cada
  archivo recogen errores de parseo por paquete: `{"frame_number": N, "error": "..."}`.
- `filter` solo puede aparecer en la raíz cuando se usa `--only`;
  `metadata` solo contiene `smsc_mode`.
- Solo se listan archivos/ítems con hallazgos o con errores de parseo; los
  totales analizados se mantienen en `summary`.
- Con `--only` se filtran `items` y `correlation` por prefijo de vector,
  conservando los totales analizados.

## 6. Vectores descartados (no activos)

Las siguientes reglas o vectores **no** se implementan y no deben producir
alertas:

- Canales encubiertos: **V2**, **V3**, **V5**, **V6**.
- TP-PID especiales: **A4**, **A5**, **A6**, **A9**, **A10**.
- UDH/estructura: **B1**, **B2**, **B3**, **B4**, **B5**, **B6**.
- Longitud/estructurales: **C1** (TP-UDL declara más bytes de los que
  existen), **C3** (bits reservados de TP-PI).

En particular, C2 no aplica ningún filtro por remitente de servicio y V4
solo alerta cuando hay bytes posteriores a `END:IMELODY`.

## 7. Referencias normativas

- 3GPP TS 23.040 — *Technical realization of the Short Message Service
  (SMS)*: formato TPDU, TP-MTI, TP-PID, TP-DCS, TP-UDL, TP-UDHI, UDH,
  concatenación (IEI `0x00`/`0x08`), IEI `0x0C`, SMS-STATUS-REPORT y
  `TP-PI`.
- 3GPP TS 23.038 — *Alphabets and language-specific information*: DCS,
  alfabeto GSM 7-bit y relación entre TP-UDL y octetos.
- 3GPP TS 24.011 — *Short Message Service (SMS) support on mobile radio
  interface*: RP-DATA/SMS-SUBMIT y TP-MTI (`MTI & 0x07`).
- 3GPP TS 29.118 — *Mobility Management Entity (MME) – Visitor Location
  Register (VLR) SGs interface specification*: encapsulado SGsAP/DTAP.
- 3GPP TS 29.002 — *Mobile Application Part (MAP)*: operaciones
  `mt-forwardSM` / `mo-forwardSM` y contenedor `sm-RP-UI`.

Las implementaciones y versiones concretas de cada especificación pueden
variar; las condiciones de este documento reflejan exactamente el código de
`scripts/sms_anomaly_detector.py`.
