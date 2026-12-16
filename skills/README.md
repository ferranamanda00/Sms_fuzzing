# Repository skills

> Nota: esta skill se copió de un proyecto SS7/SIGTRAN. Las rutas
> `documentation/`, `tools/` y `src/service/` que aparecen en la skill
> pertenecen a ese proyecto y no existen en este repositorio; aquí se conserva
> como referencia metodológica para el trabajo con especificaciones 3GPP.

## `3gpp-message-implementation`

Use this workflow when adding a message or procedure from a 3GPP specification
to the SS7/SIGTRAN stack. In Codex, request it by name and state the target
message and desired scope, for example:

> Usa la skill `3gpp-message-implementation` para implementar `<mensaje>`:
> descarga y convierte las especificaciones oficiales necesarias, analiza solo
> las secciones relevantes, guarda el plan en `documentation/plans/` e
> implementa respetando la separación de capas.

The skill lives in
[`3gpp-message-implementation/SKILL.md`](3gpp-message-implementation/SKILL.md).
Its reusable plan format is in
[`3gpp-message-implementation/plan-template.md`](3gpp-message-implementation/plan-template.md).

Besides single-message work, the skill now covers the **service-layer
architecture** of the repository (primitivas al estilo Q.771/Q.711/29.002§12):
how to expose codecs as services to external modules, the hexagonal ports and
adapters used by the service core, the TCAP transaction rules (dialog cache,
DTID filtering, Continue handling) and the test patterns used by the
`ussd_center` demo. See `documentation/plans/ss7_service_primitives_architecture.md`
and the per-service transaction requirements under `documentation/MD/*transactions.md`.
