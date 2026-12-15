# Sms_fuzzing

Repositorio de contexto para el estudio de campos SMS (3GPP TS 23.040), PDU, técnicas de canal encubierto y fuzzing sobre redes GSM.

## Contenido

- **`SMS_Formas_de_Envio_por_Campos_y_Mensaje_de_Prueba.docx`** — Documento técnico: catálogo de 25 campos SMS con secuencias TX/RX, las 6 técnicas de canal encubierto del paper de Rafique et al., formas de envío/recepción y reglas de detección.
- **`Conclusiones OpenCode 1.docx`** — Conclusiones sacadas de la bibliografía (canales encubiertos, capacidades y costes de V1–V6).
- **`references/`** — Fuentes primarias (7 PDF):
  - `SMPP_v3.4_Protocol_Implementation_for_GSM-UMTS.pdf`
  - `1783_101228.27C3.GSM-Sniffing.Nohl_Munaut.pdf`
  - `at comands.pdf`
  - `BHUSA09-Miller-FuzzingPhone-PAPER.pdf`
  - `DEF CON 22 - Brian-Gorenc-Matt-Molinyawe-Blowing-Up-The-Celly.pdf`
  - `fuzz.pdf`
  - `rafique_covertsms.pdf`
- **`skills/`** — Skill `3gpp-message-implementation` para implementar mensajes/procedimientos 3GPP en la pila SS7/SIGTRAN, junto con su plantilla de plan y el README del repositorio de skills.
- **`scripts/validate_pdus.py`** — Validador (solo stdlib) de las 29 PDUs del Anexo A, las codificaciones de «mensaje de prueba» y la marca TP-SCTS.

## Validación

```powershell
python scripts/validate_pdus.py
```

## Uso

Material de consulta y contexto para investigación y pruebas controladas de seguridad en SMS/GSM. Revisar la sección de uso responsable del documento antes de aplicar las técnicas descritas.
