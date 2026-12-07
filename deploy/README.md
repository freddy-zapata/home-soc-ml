# HomeSOC — on-premise deployment package

Deploys the **frozen SOC telemetry layer** (Wazuh 4.9 single-node + Sysmon + Suricata +
the frozen custom rules) on an on-premise physical server, so agents on the target
Windows machines ship events to it. The ML layer (scorer + notifier) is a **later**
plug-in and stays disabled until the model/thresholds are frozen in the lab.

This package is **config + instructions only**. It uses the **official** Wazuh
`wazuh-docker` single-node compose for the stack itself (more reliable than a hand-written
one) and adds the HomeSOC frozen rule on top.

## Contents

- `config/local_rules.xml` — frozen Wazuh manager rule 100050 (PowerShell, T1059.001).
- `config/suricata-custom.rules` — frozen Suricata rule sid 9000001 (SYN scan, T1046).
- `config/agent-windows-ossec.conf` — Windows agent config (Security/System/App channels,
  Sysmon, PowerShell/Operational, Suricata eve.json, FIM). `WAZUH_MANAGER_IP` and the FIM
  user paths are placeholders to fill per machine.
- `docker-compose.override.yml` — injects `local_rules.xml` into the official manager and
  reserves a disabled slot for the ML layer.
- `.env.example` — placeholders for versions/passwords.

## Order

1. Stand up the official Wazuh single-node stack on the server (pinned to 4.9.x, the lab's version).
2. Apply the override to load the frozen rule; restart the manager.
3. Put `suricata-custom.rules` on the Suricata sensor (only if a mirror port exists).
4. Install the Wazuh agent + Sysmon on the ticket server and the 2 PCs, pointing to the server IP.
5. Verify reception and that 100050 / 9000001 fire; then start observation (alerts-only).

Full step-by-step (Spanish, operational): `notas/GUIA-DESPLIEGUE-ONPREM-2026-11-26.md`.

> Keep the Wazuh version identical to the lab (4.9.x) so native rule IDs behave the same
> and B1/B2 stay comparable. Confirm the lab's exact patch with `wazuh-control info`.
